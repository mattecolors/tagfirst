/***********************************************************************************************************************
 * PLC extension rack, Renesas RA6M4, FSP 4.x, FatFs R0.14b, mbed TLS 2.28 (software build)
 * SD card services and Modbus RTU register access.
 **********************************************************************************************************************/
#include "fw.h"

#define PLC_SUCCESS         (0)
#define PLC_ERR_FILE        (1)
#define PLC_ERR_FORMAT      (2)
#define PLC_ERR_SIGNATURE   (3)
#define PLC_ERR_VERSION     (4)
#define PLC_ERR_FLASH       (5)

#define UPD_MAGIC           (0x31445055U)
#define UPD_CHUNK           (1024U)
#define SPARE_BANK_ADDR     (0x00200000U)
#define SPARE_BANK_SIZE     (0x00078000U)
#define SPARE_BANK_BLOCKS   (15U)
#define HOLDING_COUNT       (128U)
#define RECIPE_NAME_MAX     (40)
#define RECIPE_STEPS        (16U)

#define MB_EX_NONE          (0x00U)
#define MB_EX_ILLEGAL_ADDR  (0x02U)
#define MB_EX_ILLEGAL_VALUE (0x03U)

typedef struct
{
    uint32_t magic;
    uint32_t version;
    uint32_t length;
    uint32_t rsv;
    uint8_t  sig[256];
} upd_header_t;

typedef struct
{
    char    serial[16];
    uint8_t options[16];
    uint8_t sig[256];
} license_t;

typedef struct
{
    uint32_t magic;
    int32_t  name_len;
    uint32_t steps;
} recipe_header_t;

typedef struct
{
    char     name[RECIPE_NAME_MAX + 1];
    uint32_t steps;
    int16_t  setpoint[RECIPE_STEPS];
} recipe_t;

extern flash_ctrl_t * const gp_flash_ctrl;
extern uint32_t cfg_fw_version(void);
extern bool     cfg_fw_version_store(uint32_t version);
extern void     bank_toggle_and_reset(void);
extern bool     options_enable(const uint8_t options[16]);
extern const char * cfg_serial(void);

static mbedtls_pk_context g_vendor_key;
static uint16_t           g_holding[HOLDING_COUNT];
static uint8_t            g_chunk[UPD_CHUNK] __attribute__((aligned(4)));

static int upd_open (FIL * p_file, upd_header_t * p_hdr)
{
    UINT br;

    if (FR_OK != f_open(p_file, "0:/update.bin", FA_READ))
    {
        return PLC_ERR_FILE;
    }
    if ((FR_OK != f_read(p_file, p_hdr, sizeof(*p_hdr), &br)) || (sizeof(*p_hdr) != br) ||
        (UPD_MAGIC != p_hdr->magic) || (0U == p_hdr->length) || (p_hdr->length > SPARE_BANK_SIZE))
    {
        f_close(p_file);
        return PLC_ERR_FORMAT;
    }
    if (p_hdr->version <= cfg_fw_version())
    {
        f_close(p_file);
        return PLC_ERR_VERSION;
    }
    return PLC_SUCCESS;
}

static bool chunk_get (FIL * p_file, uint32_t want)
{
    UINT br = 0U;

    memset(g_chunk, 0xFF, sizeof(g_chunk));
    return (FR_OK == f_read(p_file, g_chunk, want, &br)) && (br == want);
}

static bool chunk_put (uint32_t offset)
{
    return FSP_SUCCESS == R_FLASH_HP_Write(gp_flash_ctrl, (uint32_t) (uintptr_t) g_chunk, SPARE_BANK_ADDR + offset, UPD_CHUNK);
}

static uint32_t chunk_len (uint32_t remaining)
{
    return (remaining < UPD_CHUNK) ? remaining : UPD_CHUNK;
}

int bad_sd_update (void)
{
    static FIL             file;
    static upd_header_t    hdr;
    mbedtls_sha256_context sha;
    uint8_t                digest[32];
    uint32_t               pos;
    int                    err = upd_open(&file, &hdr);
    int                    rc;

    if (PLC_SUCCESS != err)
    {
        return err;
    }

    mbedtls_sha256_init(&sha);
    rc = mbedtls_sha256_starts_ret(&sha, 0);
    rc |= mbedtls_sha256_update_ret(&sha, (const uint8_t *) &hdr, offsetof(upd_header_t, sig));
    for (pos = 0U; (0 == rc) && (pos < hdr.length); pos += UPD_CHUNK)
    {
        uint32_t n = chunk_len(hdr.length - pos);
        rc = chunk_get(&file, n) ? mbedtls_sha256_update_ret(&sha, g_chunk, n) : -1;
    }
    rc |= mbedtls_sha256_finish_ret(&sha, digest);
    mbedtls_sha256_free(&sha);

    if ((0 != rc) || (0 != mbedtls_pk_verify(&g_vendor_key, MBEDTLS_MD_SHA256, digest, sizeof(digest), hdr.sig, sizeof(hdr.sig))))
    {
        err = PLC_ERR_SIGNATURE;
        goto done;
    }

    err = PLC_ERR_FLASH;
    if ((FR_OK != f_lseek(&file, sizeof(hdr))) || (FSP_SUCCESS != R_FLASH_HP_Erase(gp_flash_ctrl, SPARE_BANK_ADDR, SPARE_BANK_BLOCKS)))
    {
        goto done;
    }
    for (pos = 0U; pos < hdr.length; pos += UPD_CHUNK)
    {
        if (!chunk_get(&file, chunk_len(hdr.length - pos)) || !chunk_put(pos)) // expect: verify-toctou
        {
            goto done;
        }
    }
    if (cfg_fw_version_store(hdr.version))
    {
        err = PLC_SUCCESS;
    }

done:
    f_close(&file);
    if (PLC_SUCCESS == err)
    {
        bank_toggle_and_reset();
    }
    return err;
}

int ok_sd_update (void)
{
    static FIL             file;
    static upd_header_t    hdr;
    mbedtls_sha256_context sha;
    uint8_t                digest[32];
    uint32_t               pos;
    int                    err = upd_open(&file, &hdr);
    int                    rc;

    if (PLC_SUCCESS != err)
    {
        return err;
    }

    mbedtls_sha256_init(&sha);
    rc = mbedtls_sha256_starts_ret(&sha, 0);
    rc |= mbedtls_sha256_update_ret(&sha, (const uint8_t *) &hdr, offsetof(upd_header_t, sig));
    if (FSP_SUCCESS != R_FLASH_HP_Erase(gp_flash_ctrl, SPARE_BANK_ADDR, SPARE_BANK_BLOCKS))
    {
        rc = -1;
    }
    for (pos = 0U; (0 == rc) && (pos < hdr.length); pos += UPD_CHUNK)
    {
        uint32_t n = chunk_len(hdr.length - pos);
        rc = (chunk_get(&file, n) && chunk_put(pos)) ? mbedtls_sha256_update_ret(&sha, g_chunk, n) : -1;
    }
    rc |= mbedtls_sha256_finish_ret(&sha, digest);
    mbedtls_sha256_free(&sha);
    f_close(&file);

    /* The spare bank is mapped out until the toggle. */
    if ((0 != rc) || (0 != mbedtls_pk_verify(&g_vendor_key, MBEDTLS_MD_SHA256, digest, sizeof(digest), hdr.sig, sizeof(hdr.sig))))
    {
        (void) R_FLASH_HP_Erase(gp_flash_ctrl, SPARE_BANK_ADDR, SPARE_BANK_BLOCKS);
        return PLC_ERR_SIGNATURE;
    }
    if (!cfg_fw_version_store(hdr.version))
    {
        return PLC_ERR_FLASH;
    }
    bank_toggle_and_reset();
    return PLC_SUCCESS;
}

int bad_license_accept (const license_t * p_lic)
{
    uint8_t digest[20];

    if (0 != strncmp(p_lic->serial, cfg_serial(), sizeof(p_lic->serial)))
    {
        return PLC_ERR_FORMAT;
    }
    if (0 != mbedtls_sha1_ret((const uint8_t *) p_lic, offsetof(license_t, sig), digest)) // expect: weak-crypto
    {
        return PLC_ERR_FORMAT;
    }
    if (0 != mbedtls_pk_verify(&g_vendor_key, MBEDTLS_MD_SHA1, digest, sizeof(digest), p_lic->sig, sizeof(p_lic->sig)))
    {
        return PLC_ERR_SIGNATURE;
    }
    return options_enable(p_lic->options) ? PLC_SUCCESS : PLC_ERR_FLASH;
}

int ok_license_accept (const license_t * p_lic)
{
    uint8_t digest[32];

    if (0 != strncmp(p_lic->serial, cfg_serial(), sizeof(p_lic->serial)))
    {
        return PLC_ERR_FORMAT;
    }
    if (0 != mbedtls_sha256_ret((const uint8_t *) p_lic, offsetof(license_t, sig), digest, 0))
    {
        return PLC_ERR_FORMAT;
    }
    if (0 != mbedtls_pk_verify(&g_vendor_key, MBEDTLS_MD_SHA256, digest, sizeof(digest), p_lic->sig, sizeof(p_lic->sig)))
    {
        return PLC_ERR_SIGNATURE;
    }
    return options_enable(p_lic->options) ? PLC_SUCCESS : PLC_ERR_FLASH;
}

/* FC 06, pdu points behind the function code.  Frame CRC and length were checked by the port layer. */
uint8_t bad_mb_write_single (const uint8_t * p_pdu)
{
    uint16_t reg   = (uint16_t) ((p_pdu[0] << 8) | p_pdu[1]);
    uint16_t value = (uint16_t) ((p_pdu[2] << 8) | p_pdu[3]);

    if (value > 10000U)
    {
        return MB_EX_ILLEGAL_VALUE;
    }
    g_holding[reg] = value; // expect: tainted-length
    return MB_EX_NONE;
}

/* FC 16 */
uint8_t ok_mb_write_multiple (const uint8_t * p_pdu, uint16_t pdu_len)
{
    uint32_t reg, qty, i;

    if (pdu_len < 7U)
    {
        return MB_EX_ILLEGAL_VALUE;
    }
    reg = ((uint32_t) p_pdu[0] << 8) | p_pdu[1];
    qty = ((uint32_t) p_pdu[2] << 8) | p_pdu[3];
    if ((0U == qty) || (qty > 123U) || (p_pdu[4] != (2U * qty)) || (pdu_len != (5U + (2U * qty))))
    {
        return MB_EX_ILLEGAL_VALUE;
    }
    if ((reg + qty) > HOLDING_COUNT)
    {
        return MB_EX_ILLEGAL_ADDR;
    }
    for (i = 0U; i < qty; i++)
    {
        g_holding[reg + i] = (uint16_t) ((p_pdu[5U + (2U * i)] << 8) | p_pdu[6U + (2U * i)]);
    }
    return MB_EX_NONE;
}

int bad_recipe_load (const char * p_path, recipe_t * p_out)
{
    static FIL      file;
    recipe_header_t hdr;
    UINT            br;
    int             err = PLC_ERR_FORMAT;

    if (FR_OK != f_open(&file, p_path, FA_READ))
    {
        return PLC_ERR_FILE;
    }
    if ((FR_OK != f_read(&file, &hdr, sizeof(hdr), &br)) || (sizeof(hdr) != br))
    {
        goto done;
    }
    if ((hdr.name_len > RECIPE_NAME_MAX) || (hdr.steps > RECIPE_STEPS))
    {
        goto done;
    }
    if ((FR_OK != f_read(&file, p_out->name, (UINT) hdr.name_len, &br)) || ((UINT) hdr.name_len != br)) // expect: signed-length
    {
        goto done;
    }
    p_out->name[br] = '\0';
    if ((FR_OK != f_read(&file, p_out->setpoint, hdr.steps * sizeof(int16_t), &br)) || (hdr.steps * sizeof(int16_t) != br))
    {
        goto done;
    }
    p_out->steps = hdr.steps;
    err = PLC_SUCCESS;

done:
    f_close(&file);
    return err;
}
