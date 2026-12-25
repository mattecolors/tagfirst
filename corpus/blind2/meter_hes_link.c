/* ============================================================================
 *  Module      : HES link, three phase meter
 *  Target      : MK64FN1M0, FreeRTOS 10, mbed TLS 2.28
 *  Description : Report sealing, tariff import, installer access, key unwrap
 * ==========================================================================*/
#include "fw.h"

typedef enum {
    HL_OK = 0,
    HL_ERR_PARAM,
    HL_ERR_FORMAT,
    HL_ERR_CRYPTO,
    HL_ERR_MEMORY,
    HL_ERR_AUTH
} hl_status_t;

#define HL_BLOCK            16u
#define HL_REPORT_MAX       480u
#define HL_MAC_LEN          32u
#define HL_TARIFF_MAGIC     0x5442u
#define INSTALLER_ROUNDS    100u
#define PHRASE_ROUNDS       210000u

typedef struct PACKED {
    uint16_t u16Magic;
    uint16_t u16Season;
    uint32_t u32Count;
} hl_tariff_hdr_t;

typedef struct PACKED {
    uint32_t u32From;
    uint32_t u32PriceMilli;
    uint8_t  u8Zone;
    uint8_t  au8Reserved[3];
} hl_tariff_rec_t;

typedef struct {
    uint32_t         u32Count;
    hl_tariff_rec_t *psRec;
} hl_tariff_table_t;

typedef struct PACKED {
    uint8_t au8Iv[12];
    uint8_t au8Ct[32];
    uint8_t au8Tag[16];
} hl_wrapped_key_t;

extern int  SecStore_ReadKek(uint8_t *pu8Kek, size_t szLen);
extern int  HesSocket_Send(const uint8_t *pu8Data, size_t szLen);
extern uint32_t MeterCfg_InstallerSalt(uint8_t au8Salt[16]);

static mbedtls_ctr_drbg_context s_sDrbg;
static mbedtls_aes_context      s_sReportEnc;
static uint8_t                  s_au8ReportMacKey[32];
static uint8_t                  s_au8Tx[16 + HL_REPORT_MAX + HL_BLOCK + HL_MAC_LEN];

static size_t prvPad(uint8_t *pu8Dst, const uint8_t *pu8Src, size_t szLen)
{
    size_t szPad = HL_BLOCK - (szLen % HL_BLOCK);

    memcpy(pu8Dst, pu8Src, szLen);
    memset(pu8Dst + szLen, (int)szPad, szPad);
    return szLen + szPad;
}

hl_status_t bad_SendReport(const uint8_t *pu8Report, size_t szLen)
{
    uint8_t au8Iv[16];
    size_t  szPadded;

    if (pu8Report == NULL || szLen == 0u || szLen > HL_REPORT_MAX)
        return HL_ERR_PARAM;
    if (mbedtls_ctr_drbg_random(&s_sDrbg, au8Iv, sizeof(au8Iv)) != 0)
        return HL_ERR_CRYPTO;

    memcpy(s_au8Tx, au8Iv, sizeof(au8Iv));
    szPadded = prvPad(&s_au8Tx[16], pu8Report, szLen);
    if (mbedtls_aes_crypt_cbc(&s_sReportEnc, MBEDTLS_AES_ENCRYPT, szPadded, au8Iv, &s_au8Tx[16], &s_au8Tx[16]) != 0) // expect: unauth-crypto
        return HL_ERR_CRYPTO;

    return HesSocket_Send(s_au8Tx, 16u + szPadded) == 0 ? HL_OK : HL_ERR_PARAM;
}

hl_status_t ok_SendReport(const uint8_t *pu8Report, size_t szLen)
{
    const mbedtls_md_info_t *psMd = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    uint8_t au8Iv[16];
    size_t  szPadded, szTotal;

    if (pu8Report == NULL || szLen == 0u || szLen > HL_REPORT_MAX || psMd == NULL)
        return HL_ERR_PARAM;
    if (mbedtls_ctr_drbg_random(&s_sDrbg, au8Iv, sizeof(au8Iv)) != 0)
        return HL_ERR_CRYPTO;

    memcpy(s_au8Tx, au8Iv, sizeof(au8Iv));
    szPadded = prvPad(&s_au8Tx[16], pu8Report, szLen);
    if (mbedtls_aes_crypt_cbc(&s_sReportEnc, MBEDTLS_AES_ENCRYPT, szPadded, au8Iv, &s_au8Tx[16], &s_au8Tx[16]) != 0)
        return HL_ERR_CRYPTO;

    szTotal = 16u + szPadded;
    if (mbedtls_md_hmac(psMd, s_au8ReportMacKey, sizeof(s_au8ReportMacKey), s_au8Tx, szTotal, &s_au8Tx[szTotal]) != 0)
        return HL_ERR_CRYPTO;
    szTotal += HL_MAC_LEN;

    return HesSocket_Send(s_au8Tx, szTotal) == 0 ? HL_OK : HL_ERR_PARAM;
}

/* Payload arrives authenticated by the DLMS layer, but its author is a head end of any age. */
hl_status_t bad_ImportTariff(const uint8_t *pu8Msg, uint32_t u32MsgLen, hl_tariff_table_t *psOut)
{
    hl_tariff_hdr_t sHdr;
    uint32_t        u32Need, i;

    if (u32MsgLen < sizeof(sHdr))
        return HL_ERR_FORMAT;
    memcpy(&sHdr, pu8Msg, sizeof(sHdr));
    if (sHdr.u16Magic != HL_TARIFF_MAGIC || sHdr.u32Count == 0u)
        return HL_ERR_FORMAT;

    u32Need = sHdr.u32Count * (uint32_t)sizeof(hl_tariff_rec_t);
    if (u32Need > u32MsgLen - sizeof(sHdr)) // expect: length-overflow
        return HL_ERR_FORMAT;

    psOut->psRec = pvPortMalloc(u32Need);
    if (psOut->psRec == NULL)
        return HL_ERR_MEMORY;
    for (i = 0u; i < sHdr.u32Count; i++)
        memcpy(&psOut->psRec[i], pu8Msg + sizeof(sHdr) + i * sizeof(hl_tariff_rec_t), sizeof(hl_tariff_rec_t));
    psOut->u32Count = sHdr.u32Count;
    return HL_OK;
}

hl_status_t ok_ImportTariff(const uint8_t *pu8Msg, uint32_t u32MsgLen, hl_tariff_table_t *psOut)
{
    hl_tariff_hdr_t sHdr;
    uint32_t        u32Need, i;

    if (u32MsgLen < sizeof(sHdr))
        return HL_ERR_FORMAT;
    memcpy(&sHdr, pu8Msg, sizeof(sHdr));
    if (sHdr.u16Magic != HL_TARIFF_MAGIC || sHdr.u32Count == 0u)
        return HL_ERR_FORMAT;
    if (sHdr.u32Count > (u32MsgLen - sizeof(sHdr)) / sizeof(hl_tariff_rec_t))
        return HL_ERR_FORMAT;

    u32Need = sHdr.u32Count * (uint32_t)sizeof(hl_tariff_rec_t);
    psOut->psRec = pvPortMalloc(u32Need);
    if (psOut->psRec == NULL)
        return HL_ERR_MEMORY;
    for (i = 0u; i < sHdr.u32Count; i++)
        memcpy(&psOut->psRec[i], pu8Msg + sizeof(sHdr) + i * sizeof(hl_tariff_rec_t), sizeof(hl_tariff_rec_t));
    psOut->u32Count = sHdr.u32Count;
    return HL_OK;
}

static hl_status_t prvStretch(const char *pcCode, size_t szCode, uint32_t u32Rounds, uint8_t au8Key[32])
{
    mbedtls_md_context_t sMd;
    uint8_t     au8Salt[16];
    hl_status_t eRet = HL_ERR_CRYPTO;

    if (MeterCfg_InstallerSalt(au8Salt) != sizeof(au8Salt))
        return HL_ERR_CRYPTO;
    mbedtls_md_init(&sMd);
    if (mbedtls_md_setup(&sMd, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1) == 0 &&
        mbedtls_pkcs5_pbkdf2_hmac(&sMd, (const unsigned char *)pcCode, szCode, au8Salt, sizeof(au8Salt),
                                  u32Rounds, 32u, au8Key) == 0)
        eRet = HL_OK;
    mbedtls_md_free(&sMd);
    return eRet;
}

/* The installer types an eight digit code on the optical head. */
hl_status_t bad_InstallerKey(const char *pcCode, uint8_t au8Key[32])
{
    size_t szCode = strlen(pcCode);

    if (szCode != 8u)
        return HL_ERR_PARAM;
    return prvStretch(pcCode, szCode, INSTALLER_ROUNDS, au8Key); // expect: weak-kdf
}

hl_status_t ok_InstallerKey(const char *pcCode, uint8_t au8Key[32])
{
    size_t szCode = strlen(pcCode);

    if (szCode < 12u || szCode > 64u)
        return HL_ERR_PARAM;
    return prvStretch(pcCode, szCode, PHRASE_ROUNDS, au8Key);
}

hl_status_t bad_UnwrapMeterKey(const hl_wrapped_key_t *psWrapped, uint8_t au8Out[32])
{
    mbedtls_gcm_context sGcm;
    uint8_t au8Kek[32]; // expect: secret-not-wiped
    int     iRc;

    if (SecStore_ReadKek(au8Kek, sizeof(au8Kek)) != 0)
        return HL_ERR_CRYPTO;

    mbedtls_gcm_init(&sGcm);
    iRc = mbedtls_gcm_setkey(&sGcm, MBEDTLS_CIPHER_ID_AES, au8Kek, 256);
    if (iRc == 0)
        iRc = mbedtls_gcm_auth_decrypt(&sGcm, sizeof(psWrapped->au8Ct), psWrapped->au8Iv, sizeof(psWrapped->au8Iv),
                                       NULL, 0, psWrapped->au8Tag, sizeof(psWrapped->au8Tag), psWrapped->au8Ct, au8Out);
    mbedtls_gcm_free(&sGcm);
    if (iRc != 0)
        return HL_ERR_AUTH;

    mbedtls_platform_zeroize(au8Kek, sizeof(au8Kek));
    return HL_OK;
}

hl_status_t ok_UnwrapMeterKey(const hl_wrapped_key_t *psWrapped, uint8_t au8Out[32])
{
    mbedtls_gcm_context sGcm;
    uint8_t     au8Kek[32];
    hl_status_t eRet = HL_ERR_CRYPTO;

    mbedtls_gcm_init(&sGcm);
    if (SecStore_ReadKek(au8Kek, sizeof(au8Kek)) != 0)
        goto exit;
    if (mbedtls_gcm_setkey(&sGcm, MBEDTLS_CIPHER_ID_AES, au8Kek, 256) != 0)
        goto exit;
    if (mbedtls_gcm_auth_decrypt(&sGcm, sizeof(psWrapped->au8Ct), psWrapped->au8Iv, sizeof(psWrapped->au8Iv),
                                 NULL, 0, psWrapped->au8Tag, sizeof(psWrapped->au8Tag), psWrapped->au8Ct, au8Out) != 0) {
        eRet = HL_ERR_AUTH;
        goto exit;
    }
    eRet = HL_OK;

exit:
    mbedtls_gcm_free(&sGcm);
    mbedtls_platform_zeroize(au8Kek, sizeof(au8Kek));
    return eRet;
}
