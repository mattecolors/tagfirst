/* Soil probe on a private LoRa star network. STM32WL55, on-chip AES and RNG. */
#include "fw.h"

#define FRM_MAX 64u
#define DIR_UP  0x40u

typedef struct PACKED { uint32_t dev_addr; uint32_t fcnt; uint8_t len; uint8_t body[FRM_MAX]; uint8_t mac[16]; } frame_t;

extern CRYP_HandleTypeDef hcryp;
extern RNG_HandleTypeDef hrng;
extern uint32_t g_dev_addr;
bool Radio_Send(const uint8_t *p, uint8_t n);
bool EE_NextFrameCounter(uint32_t *fcnt); /* increments in EEPROM, then returns the new value */
bool KMS_Load(uint8_t slot, uint32_t key[4]);
bool KMS_Store(uint8_t slot, const uint32_t key[4]);
bool AES_Cmac(const uint8_t key[16], const uint8_t *msg, uint16_t len, uint8_t mac[16]);
void Valve_Command(const uint8_t *body, uint8_t len);
enum { KMS_ENC = 1, KMS_MAC = 2, KMS_ROOT = 3 };

static const uint8_t s_join_key[16] = { 0x4d, 0xe1, 0x07, 0x9a, 0xc3, 0x58, 0x2e, 0xf6, 0x81, 0x1b, 0xd4, 0x60, 0xaf, 0x35, 0x7c, 0x92 }; // expect: hardcoded-key

static uint32_t s_last_down;

static bool aes_run(uint32_t alg, uint32_t *key, uint32_t *iv, uint32_t *in, uint32_t *out, uint16_t words)
{
    CRYP_ConfigTypeDef c = { CRYP_BYTE_SWAP, CRYP_KEYSIZE_128B, key, iv, alg };

    return HAL_CRYP_SetConfig(&hcryp, &c) == HAL_OK && HAL_CRYP_Encrypt(&hcryp, in, words, out, 20) == HAL_OK;
}

static bool frame_send(frame_t *f)
{
    uint32_t km[4];
    bool ok = KMS_Load(KMS_MAC, km) &&
              AES_Cmac((const uint8_t *)km, (const uint8_t *)f, offsetof(frame_t, mac), f->mac);

    ForceZero(km, sizeof km);
    return ok && Radio_Send((const uint8_t *)f, sizeof *f);
}

bool bad_wl_uplink(const uint8_t *samples, uint8_t len)
{
    uint32_t ke[4], in[FRM_MAX / 4] = { 0 }, out[FRM_MAX / 4];
    frame_t f = { .dev_addr = g_dev_addr, .len = len };
    bool ok;

    if (len > FRM_MAX || !EE_NextFrameCounter(&f.fcnt) || !KMS_Load(KMS_ENC, ke))
        return false;
    memcpy(in, samples, len);
    ok = aes_run(CRYP_AES_ECB, ke, NULL, in, out, FRM_MAX / 4); // expect: weak-crypto
    ForceZero(ke, sizeof ke);
    if (!ok)
        return false;
    memcpy(f.body, out, sizeof f.body);
    return frame_send(&f);
}

bool ok_wl_uplink(const uint8_t *samples, uint8_t len)
{
    uint32_t ke[4], iv[4] = { 0 }, in[FRM_MAX / 4] = { 0 }, out[FRM_MAX / 4];
    frame_t f = { .dev_addr = g_dev_addr, .len = len };
    bool ok;

    if (len > FRM_MAX || !EE_NextFrameCounter(&f.fcnt) || !KMS_Load(KMS_ENC, ke))
        return false;
    iv[0] = DIR_UP;
    iv[1] = f.dev_addr;
    iv[2] = f.fcnt;
    memcpy(in, samples, len);
    ok = aes_run(CRYP_AES_CTR, ke, iv, in, out, FRM_MAX / 4);
    ForceZero(ke, sizeof ke);
    if (!ok)
        return false;
    memcpy(f.body, out, sizeof f.body);
    return frame_send(&f);
}

/* Session keys as in LoRaWAN 1.0: one AES block over type | nonces, under the root key. */
bool ok_wl_session_keys(uint32_t app_nonce, uint32_t dev_nonce)
{
    uint32_t root[4], sk[4], blk[4] = { 0, app_nonce, dev_nonce, g_dev_addr };
    bool ok = KMS_Load(KMS_ROOT, root);

    for (uint8_t t = 1; ok && t <= 2; t++) {
        blk[0] = t;
        ok = aes_run(CRYP_AES_ECB, root, NULL, blk, sk, 4) && KMS_Store(t == 1 ? KMS_ENC : KMS_MAC, sk);
    }
    ForceZero(root, sizeof root);
    ForceZero(sk, sizeof sk);
    return ok;
}

bool bad_wl_join_request(uint16_t dev_nonce)
{
    struct PACKED { uint32_t dev_addr; uint16_t nonce; uint8_t mac[16]; } jr;

    jr.dev_addr = g_dev_addr;
    jr.nonce = dev_nonce;
    if (!AES_Cmac(s_join_key, (const uint8_t *)&jr, 6, jr.mac))
        return false;
    return Radio_Send((const uint8_t *)&jr, sizeof jr);
}

bool bad_wl_rekey(void)
{
    uint32_t k[4];
    bool ok;

    for (unsigned i = 0; i < 4; i++)
        HAL_RNG_GenerateRandomNumber(&hrng, &k[i]); // expect: rng-ignored
    ok = KMS_Store(KMS_ROOT, k);
    ForceZero(k, sizeof k);
    return ok;
}

bool ok_wl_rekey(void)
{
    uint32_t k[4];
    unsigned i = 0;
    bool ok;

    for (unsigned tries = 0; i < 4 && tries < 16; tries++)
        if (HAL_RNG_GenerateRandomNumber(&hrng, &k[i]) == HAL_OK)
            i++;
    ok = i == 4 && KMS_Store(KMS_ROOT, k);
    ForceZero(k, sizeof k);
    return ok;
}

static bool down_mac(const frame_t *f, uint8_t mac[16])
{
    uint32_t km[4];
    bool ok = KMS_Load(KMS_MAC, km) &&
              AES_Cmac((const uint8_t *)km, (const uint8_t *)f, offsetof(frame_t, mac), mac);

    ForceZero(km, sizeof km);
    return ok;
}

void bad_wl_downlink(const frame_t *f)
{
    uint8_t mac[16];

    if (f->dev_addr != g_dev_addr || f->len > FRM_MAX || !down_mac(f, mac))
        return;
    if (memcmp(mac, f->mac, sizeof mac) != 0) // expect: timing-compare
        return;
    if (f->fcnt <= s_last_down)
        return;
    s_last_down = f->fcnt;
    Valve_Command(f->body, f->len);
}

void ok_wl_downlink(const frame_t *f)
{
    uint8_t mac[16], diff = 0;

    if (f->dev_addr != g_dev_addr || f->len > FRM_MAX || !down_mac(f, mac))
        return;
    for (unsigned i = 0; i < sizeof mac; i++)
        diff |= (uint8_t)(mac[i] ^ f->mac[i]);
    if (diff != 0 || f->fcnt <= s_last_down)
        return;
    s_last_down = f->fcnt;
    Valve_Command(f->body, f->len);
}
