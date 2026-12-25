/* Bootloader for the PX-400 pump controller. STM32L4, W25Q64 on SPI1, wolfCrypt. */
#include "fw.h"

#define APP_BASE     0x08020000u
#define APP2_BASE    0x080A0000u
#define IMG_MAX      0x00018000u
#define IMG_MAGIC    0x34585031u
#define W25_CMD_READ 0x03u
#define CHUNK        256u

typedef struct PACKED { uint32_t magic; uint32_t version; uint32_t length; } img_hdr_t;
typedef struct PACKED { uint8_t sig_len; uint8_t sig[72]; } img_trl_t;
typedef struct PACKED { uint8_t op; uint32_t off; uint32_t len; } host_cmd_t;
typedef enum { BL_OK, BL_EIO, BL_EHDR, BL_ESIG, BL_EVER } bl_status_t;

extern SPI_HandleTypeDef hspi1;
extern UART_HandleTypeDef huart2;
extern const byte g_vendor_pub[65];
void w25_cs(int level);
uint32_t otp_min_version(void);
int flash_erase_range(uint32_t base, uint32_t len);
void bank_swap_and_reset(void);
uint16_t crc16_ccitt(const uint8_t *p, uint32_t n);

static uint8_t s_img[sizeof(img_hdr_t) + IMG_MAX + sizeof(img_trl_t)] __attribute__((aligned(8)));

static int w25_read(uint32_t addr, uint8_t *dst, uint32_t n)
{
    uint8_t cmd[4] = { W25_CMD_READ, (uint8_t)(addr >> 16), (uint8_t)(addr >> 8), (uint8_t)addr };
    HAL_StatusTypeDef st;

    w25_cs(0);
    st = HAL_SPI_Transmit(&hspi1, cmd, sizeof cmd, 10);
    while (st == HAL_OK && n > 0) {
        uint16_t k = (uint16_t)MIN(n, CHUNK);
        st = HAL_SPI_Receive(&hspi1, dst, k, 50);
        dst += k;
        n -= k;
    }
    w25_cs(1);
    return st == HAL_OK ? 0 : -1;
}

static int flash_put(uint32_t dst, const uint8_t *src, uint32_t n)
{
    int rc = 0;

    HAL_FLASH_Unlock();
    for (uint32_t i = 0; i < n && rc == 0; i += 8) {
        uint64_t dw = UINT64_MAX;
        memcpy(&dw, src + i, MIN(8u, n - i));
        if (HAL_FLASH_Program(FLASH_TYPEPROGRAM_DOUBLEWORD, dst + i, dw) != HAL_OK)
            rc = -1;
    }
    HAL_FLASH_Lock();
    return rc;
}

static int vendor_key_open(ecc_key *key)
{
    if (wc_ecc_init(key) != 0)
        return -1;
    if (wc_ecc_import_x963(g_vendor_pub, sizeof g_vendor_pub, key) != 0) {
        wc_ecc_free(key);
        return -1;
    }
    return 0;
}

static bl_status_t stage_to_ram(uint32_t ext)
{
    img_hdr_t *h = (img_hdr_t *)s_img;

    if (w25_read(ext, s_img, sizeof *h) != 0)
        return BL_EIO;
    if (h->magic != IMG_MAGIC || h->length == 0 || h->length > IMG_MAX)
        return BL_EHDR;
    if (w25_read(ext + sizeof *h, s_img + sizeof *h, h->length + sizeof(img_trl_t)) != 0)
        return BL_EIO;
    return BL_OK;
}

bl_status_t bad_boot_apply_ram(uint32_t ext)
{
    const img_hdr_t *h = (const img_hdr_t *)s_img;
    const img_trl_t *t;
    byte dg[32];
    ecc_key key;
    int match = 0, rc;
    bl_status_t st = stage_to_ram(ext);

    if (st != BL_OK)
        return st;
    t = (const img_trl_t *)(s_img + sizeof *h + h->length);
    if (t->sig_len > sizeof t->sig || wc_Sha256Hash(s_img, sizeof *h + h->length, dg) != 0)
        return BL_EHDR;
    if (vendor_key_open(&key) != 0)
        return BL_ESIG;
    rc = wc_ecc_verify_hash(t->sig, t->sig_len, dg, sizeof dg, &match, &key); // expect: verify-ignored
    wc_ecc_free(&key);
    if (rc != 0)
        return BL_ESIG;
    if (h->version < otp_min_version())
        return BL_EVER;
    if (flash_erase_range(APP_BASE, h->length) != 0 || flash_put(APP_BASE, s_img + sizeof *h, h->length) != 0)
        return BL_EIO;
    return BL_OK;
}

bl_status_t ok_boot_apply_ram(uint32_t ext)
{
    const img_hdr_t *h = (const img_hdr_t *)s_img;
    const img_trl_t *t;
    byte dg[32];
    ecc_key key;
    int match = 0, rc;
    bl_status_t st = stage_to_ram(ext);

    if (st != BL_OK)
        return st;
    t = (const img_trl_t *)(s_img + sizeof *h + h->length);
    if (t->sig_len > sizeof t->sig || wc_Sha256Hash(s_img, sizeof *h + h->length, dg) != 0)
        return BL_EHDR;
    if (vendor_key_open(&key) != 0)
        return BL_ESIG;
    rc = wc_ecc_verify_hash(t->sig, t->sig_len, dg, sizeof dg, &match, &key);
    wc_ecc_free(&key);
    if (rc != 0 || match != 1)
        return BL_ESIG;
    if (h->version < otp_min_version())
        return BL_EVER;
    if (flash_erase_range(APP_BASE, h->length) != 0 || flash_put(APP_BASE, s_img + sizeof *h, h->length) != 0)
        return BL_EIO;
    return BL_OK;
}

static int digest_check(const byte dg[32], const img_trl_t *t)
{
    ecc_key key;
    int match = 0, rc;

    if (t->sig_len > sizeof t->sig || vendor_key_open(&key) != 0)
        return -1;
    rc = wc_ecc_verify_hash(t->sig, t->sig_len, dg, 32, &match, &key);
    wc_ecc_free(&key);
    return (rc == 0 && match == 1) ? 0 : -1;
}

bl_status_t bad_boot_apply_ext(uint32_t ext)
{
    uint8_t buf[CHUNK];
    img_hdr_t h;
    img_trl_t t;
    wc_Sha256 sha;
    byte dg[32];
    uint32_t off, n, body = ext + sizeof h;

    if (w25_read(ext, (uint8_t *)&h, sizeof h) != 0)
        return BL_EIO;
    if (h.magic != IMG_MAGIC || h.length > IMG_MAX || h.version < otp_min_version())
        return BL_EHDR;
    if (wc_InitSha256(&sha) != 0 || wc_Sha256Update(&sha, (const byte *)&h, sizeof h) != 0)
        return BL_EIO;
    for (off = 0; off < h.length; off += n) {
        n = MIN(CHUNK, h.length - off);
        if (w25_read(body + off, buf, n) != 0 || wc_Sha256Update(&sha, buf, n) != 0)
            return BL_EIO;
    }
    if (wc_Sha256Final(&sha, dg) != 0 || w25_read(body + h.length, (uint8_t *)&t, sizeof t) != 0)
        return BL_EIO;
    if (digest_check(dg, &t) != 0)
        return BL_ESIG;
    if (flash_erase_range(APP_BASE, h.length) != 0)
        return BL_EIO;
    for (off = 0; off < h.length; off += n) {
        n = MIN(CHUNK, h.length - off);
        if (w25_read(body + off, buf, n) != 0) // expect: verify-toctou
            return BL_EIO;
        if (flash_put(APP_BASE + off, buf, n) != 0)
            return BL_EIO;
    }
    return BL_OK;
}

bl_status_t ok_boot_apply_ext(uint32_t ext)
{
    uint8_t buf[CHUNK];
    const uint8_t *bank2 = (const uint8_t *)(uintptr_t)APP2_BASE;
    img_hdr_t h;
    byte dg[32];
    uint32_t off, n, total;

    if (w25_read(ext, (uint8_t *)&h, sizeof h) != 0 || h.length > IMG_MAX)
        return BL_EHDR;
    total = sizeof h + h.length + sizeof(img_trl_t);
    if (flash_erase_range(APP2_BASE, total) != 0)
        return BL_EIO;
    for (off = 0; off < total; off += n) {
        n = MIN(CHUNK, total - off);
        if (w25_read(ext + off, buf, n) != 0 || flash_put(APP2_BASE + off, buf, n) != 0)
            return BL_EIO;
    }
    memcpy(&h, bank2, sizeof h);
    if (h.magic != IMG_MAGIC || h.length > IMG_MAX || h.version < otp_min_version())
        return BL_EHDR;
    if (wc_Sha256Hash(bank2, sizeof h + h.length, dg) != 0)
        return BL_EIO;
    if (digest_check(dg, (const img_trl_t *)(bank2 + sizeof h + h.length)) != 0)
        return BL_ESIG;
    bank_swap_and_reset();
    return BL_OK;
}

/* Service port: 2-byte block number, 256 bytes of data, CRC-16. */
bl_status_t bad_boot_service_port(uint16_t blocks)
{
    uint8_t f[2 + CHUNK + 2];

    if ((uint32_t)blocks * CHUNK > IMG_MAX || flash_erase_range(APP_BASE, IMG_MAX) != 0)
        return BL_EHDR;
    for (uint16_t i = 0; i < blocks; i++) {
        if (HAL_UART_Receive(&huart2, f, sizeof f, 2000) != HAL_OK)
            return BL_EIO;
        if (crc16_ccitt(f, sizeof f) != 0 || (uint16_t)(f[0] | f[1] << 8) != i)
            return BL_EHDR;
        if (flash_put(APP_BASE + i * CHUNK, f + 2, CHUNK) != 0) // expect: unverified-image
            return BL_EIO;
    }
    return BL_OK;
}

int bad_boot_host_fill(const uint8_t *rx, uint32_t rx_len)
{
    host_cmd_t c;

    if (rx_len < sizeof c)
        return -1;
    memcpy(&c, rx, sizeof c);
    if (c.len > rx_len - sizeof c)
        return -1;
    if (c.off + c.len > sizeof s_img) // expect: length-overflow
        return -1;
    memcpy(s_img + c.off, rx + sizeof c, c.len);
    return 0;
}

int ok_boot_host_fill(const uint8_t *rx, uint32_t rx_len)
{
    host_cmd_t c;

    if (rx_len < sizeof c)
        return -1;
    memcpy(&c, rx, sizeof c);
    if (c.len > rx_len - sizeof c)
        return -1;
    if (c.len > sizeof s_img || c.off > sizeof s_img - c.len)
        return -1;
    memcpy(s_img + c.off, rx + sizeof c, c.len);
    return 0;
}
