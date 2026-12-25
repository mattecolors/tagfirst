/* Secure bootloader for the team entry. Host talks over UART0. */
#include "fw.h"

#define APP_ADDR      0x10040000u
#define STAGE_ADDR    0x10060000u
#define VER_ADDR      0x1007E000u
#define APP_LIMIT     0x8000u
#define F_FACTORY     0x01u

extern int spi_nor_read(uint32_t off, void *dst, size_t len);

struct fw_hdr {
    uint32_t magic;
    uint32_t version;
    uint32_t size;
    uint32_t flags;
};

static const uint8_t team_pub[65] = { 0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47 };

static struct fw_hdr g_hdr;
static uint32_t g_body[APP_LIMIT / 4];
static uint8_t g_sig[72];
static uint32_t g_sig_len;

static void host_recv(void *dst, size_t n)
{
    uint8_t *p = dst;
    while (n--)
        *p++ = (uint8_t)MXC_UART_ReadCharacter(MXC_UART0);
}

static void host_msg(const char *s)
{
    while (*s)
        MXC_UART_WriteCharacter(MXC_UART0, (uint8_t)*s++);
}

static int size_ok(uint32_t n)
{
    return n != 0 && n <= APP_LIMIT && (n % 16) == 0;
}

static int receive_update(void)
{
    host_recv(&g_hdr, sizeof g_hdr);
    if (!size_ok(g_hdr.size))
        return -1;
    host_recv(g_body, g_hdr.size);
    host_recv(&g_sig_len, sizeof g_sig_len);
    if (g_sig_len > sizeof g_sig)
        return -1;
    host_recv(g_sig, g_sig_len);
    return 0;
}

static int digest_image(const struct fw_hdr *h, const void *body, uint8_t out[32])
{
    wc_Sha256 s;
    int rc = wc_InitSha256(&s);
    if (rc == 0) rc = wc_Sha256Update(&s, (const byte *)h, sizeof *h);
    if (rc == 0) rc = wc_Sha256Update(&s, body, h->size);
    if (rc == 0) rc = wc_Sha256Final(&s, out);
    wc_Sha256Free(&s);
    return rc;
}

/* 0 when the signature over header and body is good */
static int check_signature(const struct fw_hdr *h, const void *body)
{
    ecc_key key;
    uint8_t dg[32];
    int valid = 0, rc;

    if (digest_image(h, body, dg) != 0 || wc_ecc_init(&key) != 0)
        return -1;
    rc = wc_ecc_import_x963(team_pub, sizeof team_pub, &key);
    if (rc == 0)
        rc = wc_ecc_verify_hash(g_sig, g_sig_len, dg, sizeof dg, &valid, &key);
    wc_ecc_free(&key);
    return (rc == 0 && valid == 1) ? 0 : -1;
}

static int write_region(uint32_t base, const uint32_t *src, uint32_t n)
{
    for (uint32_t off = 0; off < APP_LIMIT; off += 0x2000u)
        if (MXC_FLC_PageErase(base + off) != E_NO_ERROR)
            return -1;
    return MXC_FLC_Write(base, n, (uint32_t *)src);
}

static uint32_t installed_version(void)
{
    return *(volatile uint32_t *)VER_ADDR;
}

static void commit_version(uint32_t v)
{
    uint32_t w[4] = { v, 0, 0, 0 };
    if (MXC_FLC_PageErase(VER_ADDR) == E_NO_ERROR)
        (void)MXC_FLC_Write(VER_ADDR, sizeof w, w);
}

int ok_cmd_update(void)
{
    if (receive_update() != 0 || check_signature(&g_hdr, g_body) != 0) {
        host_msg("ERR\n");
        return -1;
    }
    if (g_hdr.version < installed_version()) {
        host_msg("OLD\n");
        return -1;
    }
    if (write_region(APP_ADDR, g_body, g_hdr.size) != 0)
        return -1;
    commit_version(g_hdr.version);
    host_msg("OK\n");
    return 0;
}

int bad_cmd_update_ex(void)
{
    if (receive_update() != 0)
        return -1;
    if (!(g_hdr.flags & F_FACTORY) && check_signature(&g_hdr, g_body) != 0) {
        host_msg("ERR\n");
        return -1;
    }
    if (g_hdr.version < installed_version())
        return -1;
    if (write_region(APP_ADDR, g_body, g_hdr.size) != 0) // expect: unverified-image
        return -1;
    commit_version(g_hdr.version);
    return 0;
}

int ok_cmd_update_ex(void)
{
    if (receive_update() != 0)
        return -1;
    if (check_signature(&g_hdr, g_body) != 0) {
        host_msg("ERR\n");
        return -1;
    }
    if (g_hdr.version < installed_version())
        return -1;
    if (write_region(APP_ADDR, g_body, g_hdr.size) != 0)
        return -1;
    commit_version(g_hdr.version);
    if (g_hdr.flags & F_FACTORY)
        host_msg("FACTORY\n");
    return 0;
}

static int quick_verify(const uint8_t dg[32])
{
    ecc_key key;
    int stat = 0, rc;

    if (wc_ecc_init(&key) != 0)
        return -1;
    rc = wc_ecc_import_x963(team_pub, sizeof team_pub, &key);
    if (rc == 0)
        rc = wc_ecc_verify_hash(g_sig, g_sig_len, dg, 32, &stat, &key); // expect: verify-ignored
    wc_ecc_free(&key);
    return rc;
}

int bad_cmd_install(void)
{
    uint8_t dg[32];

    if (receive_update() != 0 || digest_image(&g_hdr, g_body, dg) != 0)
        return -1;
    if (quick_verify(dg) != 0) {
        host_msg("ERR\n");
        return -1;
    }
    if (g_hdr.version < installed_version())
        return -1;
    if (write_region(APP_ADDR, g_body, g_hdr.size) != 0)
        return -1;
    commit_version(g_hdr.version);
    return 0;
}

int ok_cmd_install(void)
{
    ecc_key key;
    uint8_t dg[32];
    int stat = 0, rc;

    if (receive_update() != 0 || digest_image(&g_hdr, g_body, dg) != 0 || wc_ecc_init(&key) != 0)
        return -1;
    rc = wc_ecc_import_x963(team_pub, sizeof team_pub, &key);
    if (rc == 0)
        rc = wc_ecc_verify_hash(g_sig, g_sig_len, dg, sizeof dg, &stat, &key);
    wc_ecc_free(&key);
    if (rc != 0 || !stat) {
        host_msg("ERR\n");
        return -1;
    }
    if (g_hdr.version < installed_version())
        return -1;
    if (write_region(APP_ADDR, g_body, g_hdr.size) != 0)
        return -1;
    commit_version(g_hdr.version);
    return 0;
}

int bad_cmd_stream(void)
{
    if (receive_update() != 0 || g_hdr.version < installed_version())
        return -1;
    if (write_region(APP_ADDR, g_body, g_hdr.size) != 0) // expect: verify-after-use
        return -1;
    if (check_signature(&g_hdr, (const void *)APP_ADDR) != 0) {
        (void)MXC_FLC_PageErase(APP_ADDR);
        host_msg("ERR\n");
        return -1;
    }
    commit_version(g_hdr.version);
    return 0;
}

static int nor_load(void)
{
    if (spi_nor_read(0, &g_hdr, sizeof g_hdr) != 0 || !size_ok(g_hdr.size))
        return -1;
    if (spi_nor_read(sizeof g_hdr, g_body, g_hdr.size) != 0)
        return -1;
    if (spi_nor_read(sizeof g_hdr + g_hdr.size, &g_sig_len, 4) != 0 || g_sig_len > sizeof g_sig)
        return -1;
    return spi_nor_read(sizeof g_hdr + g_hdr.size + 4, g_sig, g_sig_len);
}

int bad_boot_from_nor(void)
{
    uint32_t block[64];

    if (nor_load() != 0 || check_signature(&g_hdr, g_body) != 0)
        return -1;
    if (g_hdr.version < installed_version())
        return -1;
    for (uint32_t off = 0; off < APP_LIMIT; off += 0x2000u)
        if (MXC_FLC_PageErase(APP_ADDR + off) != E_NO_ERROR)
            return -1;
    for (uint32_t off = 0; off < g_hdr.size; off += 16) {
        if (spi_nor_read(sizeof g_hdr + off, block, 16) != 0)
            return -1;
        if (MXC_FLC_Write(APP_ADDR + off, 16, block) != E_NO_ERROR) // expect: verify-toctou
            return -1;
    }
    commit_version(g_hdr.version);
    return 0;
}

int ok_boot_from_nor(void)
{
    const uint32_t *staged = (const uint32_t *)STAGE_ADDR;

    if (nor_load() != 0)
        return -1;
    if (write_region(STAGE_ADDR, g_body, g_hdr.size) != 0)
        return -1;
    if (check_signature(&g_hdr, staged) != 0)
        return -1;
    if (g_hdr.version < installed_version())
        return -1;
    if (write_region(APP_ADDR, staged, g_hdr.size) != 0)
        return -1;
    commit_version(g_hdr.version);
    return 0;
}

int bad_cmd_restore(void)
{
    if (receive_update() != 0 || check_signature(&g_hdr, g_body) != 0)
        return -1;
    if (g_hdr.version < installed_version())
        host_msg("WARN old image\n");
    if (write_region(APP_ADDR, g_body, g_hdr.size) != 0) // expect: rollback
        return -1;
    commit_version(g_hdr.version);
    return 0;
}
