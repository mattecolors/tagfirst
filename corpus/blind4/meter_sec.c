/*****************************************************************************
 * MODULE   : meter_sec.c
 * PROJECT  : Three-phase residential meter, G3 modem board
 * CONTENTS : COSEM application-layer security and selector parsing
 *
 * REV  DATE        BY   NOTE
 * 1.0  2019-03-11  KJ   first release
 * 1.4  2021-09-02  KJ   push profile
 * 1.7  2023-01-20  TR   clock broadcast
 *****************************************************************************/
#include "fw.h"

#define EE_ADDR_EK          0x0040u
#define EE_ADDR_AK          0x0050u
#define EE_ADDR_TX_FC       0x0060u

#define SC_ENCRYPTED        0x20u
#define SC_AUTH_ENCRYPTED   0x30u

#define SEC_IV_LEN          12u
#define SEC_AAD_LEN         17u
#define SEC_TAG_LEN         12u
#define PUSH_MAX            240u

typedef enum { SEC_OK = 0, SEC_E_LEN, SEC_E_SC, SEC_E_REPLAY, SEC_E_CRYPT, SEC_E_EEPROM } SEC_RESULT;

typedef struct {
    uint8_t  au8Ek[16];
    uint8_t  au8Ak[16];
    uint8_t  au8OwnTitle[8];
    uint8_t  au8PeerTitle[8];
    uint32_t u32RxFc;               /* highest counter seen from the head end, saved by the power-fail ISR */
} ST_SEC_CTX;

typedef struct {
    uint16_t u16ClassId;
    uint8_t  au8Obis[6];
    int8_t   s8Attr;
} ST_COSEM_SEL;

static const uint8_t g_au8Ek0[16] = { 0x31, 0x7C, 0xE4, 0x09, 0xB2, 0x5D, 0x88, 0xF1, 0x46, 0x0A, 0xD3, 0x9E, 0x67, 0x2B, 0xC5, 0x70 }; // expect: hardcoded-key

/* AES-128 known answer, SP 800-38A F.1.1 block 1 */
static const uint8_t g_au8KatKey[16] = { 0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C };
static const uint8_t g_au8KatIn[16]  = { 0x6B, 0xC1, 0xBE, 0xE2, 0x2E, 0x40, 0x9F, 0x96, 0xE9, 0x3D, 0x7E, 0x11, 0x73, 0x93, 0x17, 0x2A };
static const uint8_t g_au8KatOut[16] = { 0x3A, 0xD7, 0x7B, 0xB4, 0x0D, 0x7A, 0x36, 0x60, 0xA8, 0x9E, 0xCA, 0xF3, 0x24, 0x66, 0xEF, 0x97 };

static void SEC_BuildIv(uint8_t *pu8Iv, const uint8_t *pu8Title, uint32_t u32Fc)
{
    memcpy(pu8Iv, pu8Title, 8u);
    put_be32(&pu8Iv[8], u32Fc);
}

static void SEC_BuildAad(uint8_t *pu8Aad, uint8_t u8Sc, const uint8_t *pu8Ak)
{
    pu8Aad[0] = u8Sc;
    memcpy(&pu8Aad[1], pu8Ak, 16u);
}

static bool SEC_IsBlank(const uint8_t *pu8, uint8_t u8Len)
{
    uint8_t u8Acc = 0xFFu;
    while (u8Len--) { u8Acc &= *pu8++; }
    return (u8Acc == 0xFFu);
}

/*---------------------------------------------------------------------------
 * Load the working keys after reset. EEPROM reads back as FF when the key
 * injection station has not been run.
 *--------------------------------------------------------------------------*/
SEC_RESULT bad_SEC_LoadKeys(ST_SEC_CTX *pstCtx)
{
    if (!EE_Read(EE_ADDR_EK, pstCtx->au8Ek, 16u) || !EE_Read(EE_ADDR_AK, pstCtx->au8Ak, 16u)) {
        return SEC_E_EEPROM;
    }
    if (SEC_IsBlank(pstCtx->au8Ek, 16u)) {
        memcpy(pstCtx->au8Ek, g_au8Ek0, 16u);
    }
    if (SEC_IsBlank(pstCtx->au8Ak, 16u)) {
        return SEC_E_EEPROM;
    }
    pstCtx->u32RxFc = 0u;
    return EE_Read(0x0064u, &pstCtx->u32RxFc, 4u) ? SEC_OK : SEC_E_EEPROM;
}

/*---------------------------------------------------------------------------
 * Power-on check of the AES engine.
 *--------------------------------------------------------------------------*/
bool ok_SEC_SelfTest(void)
{
    mbedtls_aes_context stAes;
    uint8_t au8Out[16];
    int iRc;

    mbedtls_aes_init(&stAes);
    iRc = mbedtls_aes_setkey_enc(&stAes, g_au8KatKey, 128u);
    if (iRc == 0) {
        iRc = mbedtls_aes_crypt_ecb(&stAes, MBEDTLS_AES_ENCRYPT, g_au8KatIn, au8Out);
    }
    mbedtls_aes_free(&stAes);
    return (iRc == 0) && (memcmp(au8Out, g_au8KatOut, 16u) == 0);
}

/*---------------------------------------------------------------------------
 * Disconnector command from the head end: SC | FC[4] | ct[2]
 *--------------------------------------------------------------------------*/
SEC_RESULT bad_SEC_RelayCommand(ST_SEC_CTX *pstCtx, const uint8_t *pu8Apdu, uint16_t u16Len)
{
    uint8_t  au8Ctr[16];
    uint8_t  au8Plain[2];
    uint32_t u32Fc;

    if (u16Len != 7u) {
        return SEC_E_LEN;
    }
    if (pu8Apdu[0] != SC_ENCRYPTED) {
        return SEC_E_SC;
    }
    u32Fc = get_be32(&pu8Apdu[1]);
    if (u32Fc <= pstCtx->u32RxFc) {
        return SEC_E_REPLAY;
    }

    SEC_BuildIv(au8Ctr, pstCtx->au8PeerTitle, u32Fc);
    put_be32(&au8Ctr[12], 2u);
    if (!HW_AesCtr(pstCtx->au8Ek, au8Ctr, &pu8Apdu[5], au8Plain, 2u)) { // expect: unauth-crypto
        return SEC_E_CRYPT;
    }

    pstCtx->u32RxFc = u32Fc;
    RELAY_Set(au8Plain[0] == 1u, au8Plain[1]);
    return SEC_OK;
}

/*---------------------------------------------------------------------------
 * Load limiter variant: SC | FC[4] | ct[2] | tag[12]
 *--------------------------------------------------------------------------*/
SEC_RESULT ok_SEC_LimiterCommand(ST_SEC_CTX *pstCtx, const uint8_t *pu8Apdu, uint16_t u16Len)
{
    mbedtls_gcm_context stGcm;
    uint8_t  au8Iv[SEC_IV_LEN];
    uint8_t  au8Aad[SEC_AAD_LEN];
    uint8_t  au8Plain[2];
    uint32_t u32Fc;
    int      iRc;

    if (u16Len != 7u + SEC_TAG_LEN) {
        return SEC_E_LEN;
    }
    if (pu8Apdu[0] != SC_AUTH_ENCRYPTED) {
        return SEC_E_SC;
    }
    u32Fc = get_be32(&pu8Apdu[1]);
    if (u32Fc <= pstCtx->u32RxFc) {
        return SEC_E_REPLAY;
    }

    SEC_BuildIv(au8Iv, pstCtx->au8PeerTitle, u32Fc);
    SEC_BuildAad(au8Aad, pu8Apdu[0], pstCtx->au8Ak);
    mbedtls_gcm_init(&stGcm);
    iRc = mbedtls_gcm_setkey(&stGcm, MBEDTLS_CIPHER_ID_AES, pstCtx->au8Ek, 128u);
    if (iRc == 0) {
        iRc = mbedtls_gcm_auth_decrypt(&stGcm, 2u, au8Iv, sizeof(au8Iv), au8Aad, sizeof(au8Aad),
                                       &pu8Apdu[7], SEC_TAG_LEN, &pu8Apdu[5], au8Plain);
    }
    mbedtls_gcm_free(&stGcm);
    mbedtls_platform_zeroize(au8Aad, sizeof(au8Aad));
    if (iRc != 0) {
        return SEC_E_CRYPT;
    }

    pstCtx->u32RxFc = u32Fc;
    RELAY_Set(au8Plain[0] == 1u, au8Plain[1]);
    return SEC_OK;
}

/*---------------------------------------------------------------------------
 * Clock broadcast: SC | FC[4] | ct[4] | tag[4]
 *--------------------------------------------------------------------------*/
SEC_RESULT bad_SEC_ClockBroadcast(ST_SEC_CTX *pstCtx, const uint8_t *pu8Apdu, uint16_t u16Len)
{
    mbedtls_gcm_context stGcm;
    uint8_t  au8Iv[SEC_IV_LEN];
    uint8_t  au8Aad[SEC_AAD_LEN];
    uint8_t  au8Plain[4];
    uint32_t u32Fc;
    int      iRc;

    if (u16Len != 13u) {
        return SEC_E_LEN;
    }
    if (pu8Apdu[0] != SC_AUTH_ENCRYPTED) {
        return SEC_E_SC;
    }
    u32Fc = get_be32(&pu8Apdu[1]);
    if (u32Fc <= pstCtx->u32RxFc) {
        return SEC_E_REPLAY;
    }

    SEC_BuildIv(au8Iv, pstCtx->au8PeerTitle, u32Fc);
    SEC_BuildAad(au8Aad, pu8Apdu[0], pstCtx->au8Ak);
    mbedtls_gcm_init(&stGcm);
    iRc = mbedtls_gcm_setkey(&stGcm, MBEDTLS_CIPHER_ID_AES, pstCtx->au8Ek, 128u);
    if (iRc == 0) {
        iRc = mbedtls_gcm_auth_decrypt(&stGcm, 4u, au8Iv, sizeof(au8Iv), au8Aad, sizeof(au8Aad),
                                       &pu8Apdu[9], 4u, &pu8Apdu[5], au8Plain); // expect: weak-crypto
    }
    mbedtls_gcm_free(&stGcm);
    mbedtls_platform_zeroize(au8Aad, sizeof(au8Aad));
    if (iRc != 0) {
        return SEC_E_CRYPT;
    }

    pstCtx->u32RxFc = u32Fc;
    return RTC_SetEpoch(get_be32(au8Plain)) ? SEC_OK : SEC_E_CRYPT;
}

/*---------------------------------------------------------------------------
 * Wrap a load profile block for push. pu8Out needs u16Len + 17 bytes.
 *--------------------------------------------------------------------------*/
SEC_RESULT ok_SEC_WrapPush(ST_SEC_CTX *pstCtx, const uint8_t *pu8In, uint16_t u16Len, uint8_t *pu8Out)
{
    mbedtls_gcm_context stGcm;
    uint8_t  au8Iv[SEC_IV_LEN];
    uint8_t  au8Aad[SEC_AAD_LEN];
    uint32_t u32Fc;
    int      iRc;

    if (u16Len == 0u || u16Len > PUSH_MAX) {
        return SEC_E_LEN;
    }
    if (!EE_Read(EE_ADDR_TX_FC, &u32Fc, sizeof(u32Fc)) || u32Fc == 0xFFFFFFFFu) {
        return SEC_E_EEPROM;
    }
    /* step the stored counter first: a reset in the middle only skips a value */
    u32Fc++;
    if (!EE_Write(EE_ADDR_TX_FC, &u32Fc, sizeof(u32Fc))) {
        return SEC_E_EEPROM;
    }

    pu8Out[0] = SC_AUTH_ENCRYPTED;
    put_be32(&pu8Out[1], u32Fc);
    SEC_BuildIv(au8Iv, pstCtx->au8OwnTitle, u32Fc);
    SEC_BuildAad(au8Aad, pu8Out[0], pstCtx->au8Ak);
    mbedtls_gcm_init(&stGcm);
    iRc = mbedtls_gcm_setkey(&stGcm, MBEDTLS_CIPHER_ID_AES, pstCtx->au8Ek, 128u);
    if (iRc == 0) {
        iRc = mbedtls_gcm_crypt_and_tag(&stGcm, MBEDTLS_GCM_ENCRYPT, u16Len, au8Iv, sizeof(au8Iv),
                                        au8Aad, sizeof(au8Aad), pu8In, &pu8Out[5], SEC_TAG_LEN, &pu8Out[5u + u16Len]);
    }
    mbedtls_gcm_free(&stGcm);
    mbedtls_platform_zeroize(au8Aad, sizeof(au8Aad));
    return (iRc == 0) ? SEC_OK : SEC_E_CRYPT;
}

/*---------------------------------------------------------------------------
 * GET selector on the optical port: class[2] | n | obis[n] | attr
 *--------------------------------------------------------------------------*/
SEC_RESULT bad_COSEM_ParseGet(ST_COSEM_SEL *pstSel, const uint8_t *pu8Buf, uint16_t u16Len)
{
    uint8_t u8ObisLen;

    if (u16Len < 4u) {
        return SEC_E_LEN;
    }
    u8ObisLen = pu8Buf[2];
    if (u16Len < 4u + u8ObisLen) {
        return SEC_E_LEN;
    }
    pstSel->u16ClassId = get_be16(pu8Buf);
    memcpy(pstSel->au8Obis, &pu8Buf[3], u8ObisLen); // expect: tainted-length
    pstSel->s8Attr = (int8_t)pu8Buf[3u + u8ObisLen];
    return SEC_OK;
}

/* SET carries the same selector followed by the value. */
SEC_RESULT ok_COSEM_ParseSet(ST_COSEM_SEL *pstSel, const uint8_t *pu8Buf, uint16_t u16Len, const uint8_t **ppu8Val)
{
    uint8_t u8ObisLen;

    if (u16Len < 4u) {
        return SEC_E_LEN;
    }
    u8ObisLen = pu8Buf[2];
    if (u8ObisLen != sizeof(pstSel->au8Obis) || u16Len < 4u + u8ObisLen) {
        return SEC_E_LEN;
    }
    pstSel->u16ClassId = get_be16(pu8Buf);
    memcpy(pstSel->au8Obis, &pu8Buf[3], u8ObisLen);
    pstSel->s8Attr = (int8_t)pu8Buf[3u + u8ObisLen];
    *ppu8Val = &pu8Buf[4u + u8ObisLen];
    return SEC_OK;
}
