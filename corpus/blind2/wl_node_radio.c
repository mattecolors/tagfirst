// Orchard climate node, STM32WLE5, bare metal super-loop.
// Private 868 MHz star network, on-chip AES and TRNG, keys in the KMS block.
#include "fw.h"

#define DL_HDR          8           // dev_addr | fcnt
#define DL_TAG          8
#define DL_BODY_MAX     48
#define RELAY_HDR       6           // hop | src | seq
#define RELAY_TRAILER   8
#define CRYP_TMO        10
#define UL_MAX          64

enum { RET_OK, RET_DROP, RET_HW };
enum { KMS_SLOT_DL_MAC = 3, KMS_SLOT_UL_ENC = 4 };

typedef struct {
    uint8_t  hop;
    uint8_t  len;
    uint8_t  data[255];
} relay_msg_t;

typedef struct { uint32_t w[4]; } secret128_t;

typedef struct {
    uint32_t dev_addr;
    uint32_t fcnt;
    uint32_t ct[UL_MAX / 4];
    uint32_t tag[4];
} ul_frame_t;

extern CRYP_HandleTypeDef hcryp;
extern RNG_HandleTypeDef  hrng;

extern int  kms_cmac(uint8_t slot, const uint8_t *msg, uint16_t len, uint8_t out[16]);
extern int  kms_read(uint8_t slot, uint32_t key[4]);
extern int  relay_mac_ok(const uint8_t *frm, uint8_t len);
extern int  nvm_next_fcnt(uint32_t *fcnt);
extern int  nvm_save_dl_fcnt(uint32_t fcnt);
extern void valve_set(uint8_t idx, uint8_t pct);
extern void period_set(uint16_t minutes);

static uint32_t s_dev_addr;
static uint32_t s_dl_fcnt;
static uint32_t s_dl_key[4];        // loaded by node_init()

static uint32_t rd32(const uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static void scrub(uint32_t *w, int n)
{
    volatile uint32_t *p = w;
    while (n-- > 0)
        *p++ = 0;
}

static int ctr_config(uint32_t *key, uint32_t *iv, uint32_t fcnt)
{
    CRYP_ConfigTypeDef c = { 0 };

    iv[0] = s_dev_addr;
    iv[1] = fcnt;
    iv[2] = 0x646C0000u;
    iv[3] = 0;
    c.DataType = CRYP_DATATYPE_8B;
    c.KeySize = CRYP_KEYSIZE_128B;
    c.Algorithm = CRYP_AES_CTR;
    c.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;
    c.pKey = key;
    c.pInitVect = iv;
    return HAL_CRYP_SetConfig(&hcryp, &c) == HAL_OK ? RET_OK : RET_HW;
}

static void run_downlink(const uint8_t *cmd, int len)
{
    int i = 0;

    while (i + 3 <= len) {
        switch (cmd[i]) {
        case 'V':
            if (cmd[i + 1] < 4 && cmd[i + 2] <= 100)
                valve_set(cmd[i + 1], cmd[i + 2]);
            break;
        case 'P':
            period_set((uint16_t)(cmd[i + 1] << 8 | cmd[i + 2]));
            break;
        default:
            return;
        }
        i += 3;
    }
}

// The radio has already dropped frames with a wrong LoRa CRC.
int bad_downlink(const uint8_t *frm, uint8_t len)
{
    uint32_t ct[DL_BODY_MAX / 4], pt[DL_BODY_MAX / 4], iv[4], fcnt;
    uint8_t  body;

    if (len <= DL_HDR || len > DL_HDR + DL_BODY_MAX || rd32(frm) != s_dev_addr)
        return RET_DROP;
    fcnt = rd32(frm + 4);
    if (fcnt <= s_dl_fcnt)
        return RET_DROP;

    body = len - DL_HDR;
    memcpy(ct, frm + DL_HDR, body);
    if (ctr_config(s_dl_key, iv, fcnt) != RET_OK)
        return RET_HW;
    if (HAL_CRYP_Decrypt(&hcryp, ct, body, pt, CRYP_TMO) != HAL_OK) // expect: unauth-crypto
        return RET_HW;
    s_dl_fcnt = fcnt;
    if (nvm_save_dl_fcnt(fcnt) != 0)
        return RET_HW;
    run_downlink((const uint8_t *)pt, body);
    return RET_OK;
}

int ok_downlink(const uint8_t *frm, uint8_t len)
{
    uint32_t ct[DL_BODY_MAX / 4], pt[DL_BODY_MAX / 4], iv[4], fcnt;
    uint8_t  mac[16], acc = 0, body, i;

    if (len <= DL_HDR + DL_TAG || len > DL_HDR + DL_BODY_MAX + DL_TAG || rd32(frm) != s_dev_addr)
        return RET_DROP;
    fcnt = rd32(frm + 4);
    if (fcnt <= s_dl_fcnt)
        return RET_DROP;

    body = len - DL_HDR - DL_TAG;
    if (kms_cmac(KMS_SLOT_DL_MAC, frm, DL_HDR + body, mac) != 0)
        return RET_HW;
    for (i = 0; i < DL_TAG; i++)
        acc |= mac[i] ^ frm[DL_HDR + body + i];
    if (acc != 0)
        return RET_DROP;

    memcpy(ct, frm + DL_HDR, body);
    if (ctr_config(s_dl_key, iv, fcnt) != RET_OK || HAL_CRYP_Decrypt(&hcryp, ct, body, pt, CRYP_TMO) != HAL_OK)
        return RET_HW;
    s_dl_fcnt = fcnt;
    if (nvm_save_dl_fcnt(fcnt) != 0)
        return RET_HW;
    run_downlink((const uint8_t *)pt, body);
    return RET_OK;
}

// Join secret, sent to the gateway inside the NFC commissioning exchange.
void bad_make_join_secret(secret128_t *out)
{
    int i;

    for (i = 0; i < 4; i++)
        HAL_RNG_GenerateRandomNumber(&hrng, &out->w[i]); // expect: rng-ignored
}

int ok_make_join_secret(secret128_t *out)
{
    int i, tries;

    for (i = 0; i < 4; i++) {
        for (tries = 0; HAL_RNG_GenerateRandomNumber(&hrng, &out->w[i]) != HAL_OK; tries++) {
            if (tries == 3) {
                scrub(out->w, 4);
                return RET_HW;
            }
            HAL_Delay(1);
        }
    }
    return RET_OK;
}

static int gcm_seal(uint32_t *key, uint32_t *pt, uint16_t len, ul_frame_t *f)
{
    CRYP_ConfigTypeDef c = { 0 };
    uint32_t iv[4];

    if (len == 0 || len > UL_MAX || nvm_next_fcnt(&f->fcnt) != 0)
        return RET_DROP;
    f->dev_addr = s_dev_addr;
    iv[0] = s_dev_addr;
    iv[1] = f->fcnt;
    iv[2] = 0x756C0000u;
    iv[3] = 2;
    c.DataType = CRYP_DATATYPE_8B;
    c.KeySize = CRYP_KEYSIZE_128B;
    c.Algorithm = CRYP_AES_GCM;
    c.DataWidthUnit = CRYP_DATAWIDTHUNIT_BYTE;
    c.pKey = key;
    c.pInitVect = iv;
    c.Header = &f->dev_addr;
    c.HeaderSize = 2;
    if (HAL_CRYP_SetConfig(&hcryp, &c) != HAL_OK || HAL_CRYP_Encrypt(&hcryp, pt, len, f->ct, CRYP_TMO) != HAL_OK ||
        HAL_CRYPEx_AESGCM_GenerateAuthTAG(&hcryp, f->tag, CRYP_TMO) != HAL_OK)
        return RET_HW;
    return RET_OK;
}

int bad_seal_reading(uint32_t *pt, uint16_t len, ul_frame_t *f)
{
    static uint32_t net[4] = { 0x8F3A11C6u, 0x04D97E52u, 0xB16C20FBu, 0x7735E8A9u }; // expect: hardcoded-key

    return gcm_seal(net, pt, len, f);
}

int ok_seal_reading(uint32_t *pt, uint16_t len, ul_frame_t *f)
{
    uint32_t net[4] = { 0 };
    int      ret = RET_HW;

    if (kms_read(KMS_SLOT_UL_ENC, net) == 0)
        ret = gcm_seal(net, pt, len, f);
    scrub(net, 4);
    return ret;
}

// hop | src(2) | seq(3) | data | mac(8)
int bad_relay_unpack(const uint8_t *frm, uint8_t len, relay_msg_t *msg)
{
    size_t body = (size_t)len - RELAY_HDR - RELAY_TRAILER;

    memcpy(msg->data, frm + RELAY_HDR, body); // expect: length-overflow
    msg->len = (uint8_t)body;
    msg->hop = frm[0];
    return relay_mac_ok(frm, len) ? RET_OK : RET_DROP;
}
