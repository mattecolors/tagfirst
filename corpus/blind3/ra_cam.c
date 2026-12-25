/* IP camera, Renesas RA6M5, FSP, FatFs, mbedTLS 2.28. Web API, storage key and firmware update. */
#include "fw.h"

typedef enum { FSP_SUCCESS = 0, FSP_ERR_ASSERTION = 1, FSP_ERR_INVALID_SIZE = 9, FSP_ERR_ABORTED = 13,
               FSP_ERR_CRYPTO = 0x10000 } fsp_err_t;
typedef struct { uint8_t unique_id_bytes[16]; } bsp_unique_id_t;
typedef void flash_ctrl_t;
fsp_err_t R_FLASH_HP_Write(flash_ctrl_t *const p_api_ctrl, uint32_t const src_address, uint32_t flash_address,
                           uint32_t const num_bytes);
const bsp_unique_id_t *R_BSP_UniqueIdGet(void);
extern flash_ctrl_t *const g_flash_ctrl;

#define APP_ADDR 0x00020000u
#define APP_MAX  0x00080000u
#define HDR_MAGIC 0x4d414352u
#define SIG_LEN  256u
typedef struct { uint32_t magic, version, size, pad[29]; } cam_hdr_t; /* 128 bytes, first part of the image */
typedef enum { OTA_BEGIN, OTA_DATA, OTA_END } ota_ev_t;

fsp_err_t app_erase(void);
fsp_err_t otp_root_secret(uint8_t out[32]);
uint32_t nv_version(void);
int release_sig_ok(const uint8_t dg[32], const uint8_t sig[SIG_LEN]); /* 1 when the signature is valid */
extern struct { char api_token[33]; } g_cfg;
extern uint8_t g_sdram[APP_MAX + SIG_LEN];
static uint8_t s_blk[1024];
static struct { mbedtls_sha256_context sha; uint32_t off, size; } s_ota;

#define TRY(x) do { fsp_err_t e_ = (x); if (e_ != FSP_SUCCESS) return e_; } while (0)

static fsp_err_t hdr_check(const cam_hdr_t *h)
{
    if (h->magic != HDR_MAGIC || h->size < sizeof *h || h->size > APP_MAX)
        return FSP_ERR_INVALID_SIZE;
    return h->version > nv_version() ? FSP_SUCCESS : FSP_ERR_ABORTED;
}

static fsp_err_t app_write(uint32_t off, const uint8_t *src, uint32_t n)
{
    return R_FLASH_HP_Write(g_flash_ctrl, (uint32_t)(uintptr_t)src, APP_ADDR + off, (n + 127u) & ~127u);
}

int bad_cam_api_auth(const char *hdr_token)
{
    if (hdr_token == NULL || g_cfg.api_token[0] == '\0')
        return 401;
    if (strcmp(hdr_token, g_cfg.api_token) != 0) // expect: timing-compare
        return 401;
    return 200;
}

int ok_cam_api_auth(const char *hdr_token)
{
    if (hdr_token == NULL || strlen(hdr_token) != 32 || strlen(g_cfg.api_token) != 32)
        return 401;
    return mbedtls_ct_memcmp(hdr_token, g_cfg.api_token, 32) == 0 ? 200 : 401;
}

void bad_cam_session_cookie(char out[33])
{
    for (int i = 0; i < 4; i++)
        snprintf(out + i * 8, 9, "%08x", (unsigned)rand()); // expect: weak-rng
}

/* Key for the recordings on the SD card. */
fsp_err_t bad_cam_storage_key(uint8_t key[32])
{
    const bsp_unique_id_t *uid = R_BSP_UniqueIdGet();

    if (mbedtls_sha256_ret(uid->unique_id_bytes, sizeof uid->unique_id_bytes, key, 0) != 0) // expect: weak-kdf
        return FSP_ERR_CRYPTO;
    return FSP_SUCCESS;
}

fsp_err_t ok_cam_storage_key(uint8_t key[32])
{
    const bsp_unique_id_t *uid = R_BSP_UniqueIdGet();
    uint8_t root[32];
    int rc;

    TRY(otp_root_secret(root));
    rc = mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), uid->unique_id_bytes, sizeof uid->unique_id_bytes,
                      root, sizeof root, (const uint8_t *)"rec", 3, key, 32);
    mbedtls_platform_zeroize(root, sizeof root);
    return rc == 0 ? FSP_SUCCESS : FSP_ERR_CRYPTO;
}

/* Called by the HTTP upload handler; DATA comes in blocks of 1024 bytes, END carries the signature. */
fsp_err_t bad_cam_ota_event(ota_ev_t ev, const uint8_t *p, uint32_t n)
{
    cam_hdr_t h;
    uint8_t dg[32];

    switch (ev) {
    case OTA_BEGIN:
        if (n != sizeof h)
            return FSP_ERR_INVALID_SIZE;
        memcpy(&h, p, sizeof h);
        TRY(hdr_check(&h));
        s_ota.size = h.size;
        s_ota.off = sizeof h;
        mbedtls_sha256_init(&s_ota.sha);
        if (mbedtls_sha256_starts_ret(&s_ota.sha, 0) != 0 || mbedtls_sha256_update_ret(&s_ota.sha, p, n) != 0)
            return FSP_ERR_CRYPTO;
        TRY(app_erase());
        return app_write(0, p, n);
    case OTA_DATA:
        if (n > sizeof s_blk || n > s_ota.size - s_ota.off)
            return FSP_ERR_INVALID_SIZE;
        memcpy(s_blk, p, n);
        if (mbedtls_sha256_update_ret(&s_ota.sha, s_blk, n) != 0)
            return FSP_ERR_CRYPTO;
        TRY(app_write(s_ota.off, s_blk, n)); // expect: verify-after-use
        s_ota.off += n;
        return FSP_SUCCESS;
    case OTA_END:
        if (n != SIG_LEN || s_ota.off != s_ota.size || mbedtls_sha256_finish_ret(&s_ota.sha, dg) != 0)
            return FSP_ERR_ABORTED;
        return release_sig_ok(dg, p) == 1 ? FSP_SUCCESS : FSP_ERR_CRYPTO;
    }
    return FSP_ERR_ASSERTION;
}

fsp_err_t bad_cam_sd_update(FIL *fp)
{
    mbedtls_sha256_context sha;
    cam_hdr_t h;
    uint8_t dg[32], sig[SIG_LEN];
    uint32_t off, n;
    UINT got;
    int rc;

    if (f_read(fp, &h, sizeof h, &got) != FR_OK || got != sizeof h)
        return FSP_ERR_ABORTED;
    TRY(hdr_check(&h));
    mbedtls_sha256_init(&sha);
    rc = mbedtls_sha256_starts_ret(&sha, 0) | mbedtls_sha256_update_ret(&sha, (const uint8_t *)&h, sizeof h);
    for (off = sizeof h; rc == 0 && off < h.size; off += n) {
        n = MIN(sizeof s_blk, h.size - off);
        if (f_read(fp, s_blk, n, &got) != FR_OK || got != n)
            return FSP_ERR_ABORTED;
        rc = mbedtls_sha256_update_ret(&sha, s_blk, n);
    }
    if (rc != 0 || mbedtls_sha256_finish_ret(&sha, dg) != 0)
        return FSP_ERR_CRYPTO;
    if (f_read(fp, sig, SIG_LEN, &got) != FR_OK || got != SIG_LEN || release_sig_ok(dg, sig) != 1)
        return FSP_ERR_CRYPTO;
    TRY(app_erase());
    if (f_lseek(fp, 0) != FR_OK)
        return FSP_ERR_ABORTED;
    for (off = 0; off < h.size; off += n) {
        n = MIN(sizeof s_blk, h.size - off);
        if (f_read(fp, s_blk, n, &got) != FR_OK || got != n) // expect: verify-toctou
            return FSP_ERR_ABORTED;
        TRY(app_write(off, s_blk, n));
    }
    return FSP_SUCCESS;
}

fsp_err_t ok_cam_sd_update(FIL *fp)
{
    const cam_hdr_t *h = (const cam_hdr_t *)g_sdram;
    uint8_t dg[32];
    UINT got;

    if (f_read(fp, g_sdram, sizeof g_sdram, &got) != FR_OK || got < sizeof *h)
        return FSP_ERR_ABORTED;
    TRY(hdr_check(h));
    if (got < h->size + SIG_LEN || mbedtls_sha256_ret(g_sdram, h->size, dg, 0) != 0)
        return FSP_ERR_ABORTED;
    if (release_sig_ok(dg, g_sdram + h->size) != 1)
        return FSP_ERR_CRYPTO;
    TRY(app_erase());
    return app_write(0, g_sdram, h->size);
}
