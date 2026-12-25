/* UDS (ISO 14229) programming services for a body controller. NXP S32K144, SDK drivers, CSEc. */
#include "fw.h"

typedef enum { STATUS_SUCCESS = 0, STATUS_ERROR = 1 } status_t;
typedef enum { CSEC_BOOT_MAC_KEY = 2, CSEC_KEY_1 = 4, CSEC_KEY_2 = 5 } csec_key_id_t;
typedef struct { uint32_t PFlashBase, PFlashSize, DFlashBase; } flash_ssd_config_t;
status_t CSEC_DRV_GenerateRND(uint8_t *rnd);
status_t CSEC_DRV_GenerateMAC(csec_key_id_t keyId, const uint8_t *msg, uint32_t msgLen, uint8_t *cmac, uint32_t timeout);
status_t CSEC_DRV_VerifyMAC(csec_key_id_t keyId, const uint8_t *msg, uint32_t msgLen, const uint8_t *mac,
                            uint16_t macLen, bool *verifStatus, uint32_t timeout);
status_t FLASH_DRV_EraseSector(const flash_ssd_config_t *pSSDConfig, uint32_t dest, uint32_t size);
status_t FLASH_DRV_Program(const flash_ssd_config_t *pSSDConfig, uint32_t dest, uint32_t size, const uint8_t *pData);
extern const flash_ssd_config_t flashSSDConfig;

enum { NRC_OK = 0x00, NRC_LEN = 0x13, NRC_SEQ = 0x24, NRC_RANGE = 0x31, NRC_KEY = 0x35, NRC_PROG = 0x72, NRC_BLOCK = 0x73 };
#define APP_START   0x00010000u
#define APP_SIZE    0x00030000u
#define STAGE_START 0x00040000u
#define BLOCK_LEN   256u
#define CAL_COUNT   24u
#define VER_OFF     0x200u

typedef struct { uint32_t len; uint32_t rsvd; uint8_t cmac[16]; } stage_hdr_t; /* cmac covers the image; version word at VER_OFF in it */
static struct { uint32_t next; uint8_t bsc; bool unlocked; bool seeded; uint8_t seed[16]; } S;
static uint16_t s_cal[CAL_COUNT];
static uint16_t s_trace[8];
uint32_t nv_app_version(void);
int cal_commit(const uint16_t *cal, uint32_t n);

static bool csec_mac_good(const uint8_t *p, uint32_t n, const uint8_t mac[16])
{
    bool good = false;
    return CSEC_DRV_VerifyMAC(CSEC_KEY_1, p, n * 8u, mac, 128u, &good, 500u) == STATUS_SUCCESS && good;
}

static bool stage_newer(const stage_hdr_t *h)
{
    uint32_t v;

    if (h->len < VER_OFF + sizeof v || h->len > APP_SIZE - 8u)
        return false;
    memcpy(&v, (const uint8_t *)(h + 1) + VER_OFF, sizeof v);
    return v > nv_app_version();
}

static status_t copy_stage(uint32_t len)
{
    status_t st = FLASH_DRV_EraseSector(&flashSSDConfig, APP_START, APP_SIZE);

    if (st == STATUS_SUCCESS)
        st = FLASH_DRV_Program(&flashSSDConfig, APP_START, (len + 7u) & ~7u,
                               (const uint8_t *)(uintptr_t)(STAGE_START + sizeof(stage_hdr_t)));
    return st;
}

/* 0x36 blockSequenceCounter data[256] */
static uint8_t bad_uds_transfer_data(const uint8_t *req, uint16_t len)
{
    if (!S.unlocked || len != 2u + BLOCK_LEN)
        return NRC_LEN;
    if (req[1] != (uint8_t)(S.bsc + 1u))
        return NRC_BLOCK;
    if (S.next > APP_SIZE - BLOCK_LEN)
        return NRC_RANGE;
    if (FLASH_DRV_Program(&flashSSDConfig, APP_START + S.next, BLOCK_LEN, req + 2) != STATUS_SUCCESS) // expect: unverified-image
        return NRC_PROG;
    S.next += BLOCK_LEN;
    S.bsc++;
    return NRC_OK;
}

/* 0x31 01 FF01 */
static uint8_t bad_uds_activate(const uint8_t *req, uint16_t len)
{
    const stage_hdr_t *h = (const stage_hdr_t *)(uintptr_t)STAGE_START;

    if (!S.unlocked || len != 4 || req[1] != 1)
        return NRC_SEQ;
    if (!stage_newer(h))
        return NRC_RANGE;
    if (copy_stage(h->len) != STATUS_SUCCESS) // expect: verify-after-use
        return NRC_PROG;
    if (!csec_mac_good((const uint8_t *)(uintptr_t)APP_START, h->len, h->cmac))
        return NRC_PROG;
    return NRC_OK;
}

static uint8_t ok_uds_activate(const uint8_t *req, uint16_t len)
{
    const stage_hdr_t *h = (const stage_hdr_t *)(uintptr_t)STAGE_START;

    if (!S.unlocked || len != 4 || req[1] != 1)
        return NRC_SEQ;
    if (!stage_newer(h))
        return NRC_RANGE;
    if (!csec_mac_good((const uint8_t *)(h + 1), h->len, h->cmac))
        return NRC_PROG;
    return copy_stage(h->len) == STATUS_SUCCESS ? NRC_OK : NRC_PROG;
}

/* 0x3D index value_hi value_lo */
static uint8_t bad_uds_write_cal(const uint8_t *req, uint16_t len)
{
    uint8_t idx;

    if (!S.unlocked || len != 4)
        return NRC_LEN;
    idx = req[1];
    if (idx > CAL_COUNT)
        return NRC_RANGE;
    s_cal[idx] = (uint16_t)(req[2] << 8 | req[3]); // expect: tainted-length
    return cal_commit(s_cal, CAL_COUNT) == 0 ? NRC_OK : NRC_PROG;
}

static uint8_t ok_uds_write_cal(const uint8_t *req, uint16_t len)
{
    uint8_t idx;

    if (!S.unlocked || len != 4)
        return NRC_LEN;
    idx = req[1];
    s_trace[idx & 7u] = (uint16_t)(req[2] << 8 | req[3]);
    if (idx >= CAL_COUNT)
        return NRC_RANGE;
    s_cal[idx] = (uint16_t)(req[2] << 8 | req[3]);
    return cal_commit(s_cal, CAL_COUNT) == 0 ? NRC_OK : NRC_PROG;
}

static uint8_t uds_seed(const uint8_t *req, uint16_t len)
{
    (void)req;
    S.seeded = len == 2 && CSEC_DRV_GenerateRND(S.seed) == STATUS_SUCCESS;
    return S.seeded ? NRC_OK : NRC_SEQ;
}

static uint8_t key_response(const uint8_t *want, const uint8_t *got)
{
    S.seeded = false;
    S.unlocked = mbedtls_ct_memcmp(want, got, 16) == 0;
    return S.unlocked ? NRC_OK : NRC_KEY;
}

/* 0x27 02 key[16] */
static uint8_t bad_uds_send_key(const uint8_t *req, uint16_t len)
{
    static const uint8_t oem[16] = { 0x71, 0xc8, 0x05, 0x3f, 0xba, 0x94, 0x1e, 0xd2, 0x66, 0x0b, 0xe7, 0x49, 0xa3, 0x5c, 0xf0, 0x28 }; // expect: hardcoded-key
    uint8_t mac[32];

    if (len != 18 || !S.seeded)
        return NRC_SEQ;
    if (mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), oem, sizeof oem, S.seed, 16, mac) != 0)
        return NRC_KEY;
    return key_response(mac, req + 2);
}

static uint8_t ok_uds_send_key(const uint8_t *req, uint16_t len)
{
    uint8_t mac[16];

    if (len != 18 || !S.seeded)
        return NRC_SEQ;
    if (CSEC_DRV_GenerateMAC(CSEC_KEY_2, S.seed, 128u, mac, 100u) != STATUS_SUCCESS)
        return NRC_KEY;
    return key_response(mac, req + 2);
}

typedef uint8_t (*uds_fn)(const uint8_t *req, uint16_t len);
static const struct { uint8_t sid, sub, variant; uds_fn fn; } k_services[] = {
    { 0x27, 1, 0, uds_seed },             { 0x27, 1, 1, uds_seed },
    { 0x27, 2, 0, bad_uds_send_key },     { 0x27, 2, 1, ok_uds_send_key },
    { 0x31, 1, 0, bad_uds_activate },     { 0x31, 1, 1, ok_uds_activate },
    { 0x36, 0, 0, bad_uds_transfer_data },
    { 0x3D, 0, 0, bad_uds_write_cal },    { 0x3D, 0, 1, ok_uds_write_cal },
};

uint8_t uds_dispatch(uint8_t variant, const uint8_t *req, uint16_t len)
{
    if (len < 2)
        return NRC_LEN;
    for (size_t i = 0; i < sizeof k_services / sizeof k_services[0]; i++)
        if (k_services[i].sid == req[0] && k_services[i].variant == variant &&
            (k_services[i].sub == 0 || k_services[i].sub == req[1]))
            return k_services[i].fn(req, len);
    return 0x11;
}
