/* Door controller on MAX78000: reader link and plug-in loader. */
#include "fw.h"

#define PLUGIN_BASE   0x10060000u
#define PLUGIN_MAX    8192u
#define PAGE_SZ       8192u
#define NV_SLOT_A     0x10070000u
#define NV_SLOT_B     0x10072000u
#define PLUGIN_VER    0x10074000u

extern int ext_flash_read(uint32_t addr, void *dst, size_t n);

typedef struct {
    uint32_t version;
    uint32_t length;
    uint8_t  sig[64];
} plugin_hdr_t;

static const uint8_t vendor_pub[32] = {
    0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a,
};

static uint8_t reader_key_tx[16];   /* filled from secure storage at boot */
static uint8_t reader_key_ev[16];
static uint8_t component_id[4];

static void scrub(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
}

static void port_write(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        MXC_UART_WriteCharacter(MXC_UART0, p[i]);
}

static int gcm_send(const uint8_t *key, const uint8_t iv[12], const uint8_t *msg, size_t n)
{
    Aes aes;
    uint8_t ct[64], tag[16];
    int rc;

    if (n > sizeof ct || wc_AesInit(&aes, NULL, INVALID_DEVID) != 0)
        return -1;
    rc = wc_AesGcmSetKey(&aes, key, 16);
    if (rc == 0)
        rc = wc_AesGcmEncrypt(&aes, ct, msg, (word32)n, iv, 12, tag, sizeof tag, NULL, 0);
    wc_AesFree(&aes);
    scrub(&aes, sizeof aes);
    if (rc != 0)
        return -1;
    port_write(iv, 12);
    port_write(ct, n);
    port_write(tag, sizeof tag);
    return 0;
}

static int hash_bytes(wc_Sha256 *s, const void *p, size_t n)
{
    return wc_Sha256Update(s, p, (word32)n);
}

static int vendor_signed(const uint8_t *digest, const uint8_t *sig)
{
    ed25519_key k;
    int res = 0, rc;

    if (wc_ed25519_init(&k) != 0)
        return 0;
    rc = wc_ed25519_import_public(vendor_pub, sizeof vendor_pub, &k);
    if (rc == 0)
        rc = wc_ed25519_verify_msg(sig, 64, digest, 32, &res, &k);
    wc_ed25519_free(&k);
    return rc == 0 && res == 1;
}

static uint32_t plugin_version(void)
{
    uint32_t v;
    MXC_FLC_Read((int)PLUGIN_VER, &v, sizeof v);
    return v;
}

static int set_plugin_version(uint32_t v)
{
    uint32_t w[4] = { v, 0, 0, 0 };
    if (MXC_FLC_PageErase(PLUGIN_VER) != E_NO_ERROR)
        return -1;
    return MXC_FLC_Write(PLUGIN_VER, sizeof w, w);
}

/* two-slot counter; the older slot is rewritten so one valid copy always remains */
static int nv_next(uint32_t *out)
{
    uint32_t a[4], b[4];
    MXC_FLC_Read((int)NV_SLOT_A, a, sizeof a);
    MXC_FLC_Read((int)NV_SLOT_B, b, sizeof b);

    uint32_t va = (a[0] == ~a[1]) ? a[0] : 0;
    uint32_t vb = (b[0] == ~b[1]) ? b[0] : 0;
    uint32_t hi = va > vb ? va : vb;
    uint32_t addr = va > vb ? NV_SLOT_B : NV_SLOT_A;
    if (hi == UINT32_MAX)
        return -1;

    uint32_t w[4] = { hi + 1, ~(hi + 1), 0, 0 };
    if (MXC_FLC_PageErase(addr) != E_NO_ERROR || MXC_FLC_Write(addr, sizeof w, w) != E_NO_ERROR)
        return -1;
    *out = hi + 1;
    return 0;
}

int bad_report_state(const uint8_t *state, size_t n)
{
    uint8_t iv[12] = {0};

    memcpy(iv, component_id, sizeof component_id);
    memcpy(iv + 4, "STATE", 5);
    return gcm_send(reader_key_tx, iv, state, n); // expect: nonce-reuse
}

int ok_report_state(const uint8_t *state, size_t n)
{
    uint8_t iv[12] = {0};
    uint32_t seq;

    if (nv_next(&seq) != 0)
        return -1;
    memcpy(iv, component_id, sizeof component_id);
    memcpy(iv + 4, &seq, sizeof seq);
    return gcm_send(reader_key_ev, iv, state, n);
}

int bad_plugin_install(void)
{
    static uint32_t page[256];
    plugin_hdr_t h;
    wc_Sha256 sha;
    uint8_t digest[32];

    if (ext_flash_read(0, &h, sizeof h) != 0 || h.length > PLUGIN_MAX || (h.length & 15u))
        return -1;
    if (h.version <= plugin_version())
        return -1;

    wc_InitSha256(&sha);
    hash_bytes(&sha, &h.version, sizeof h.version);
    hash_bytes(&sha, &h.length, sizeof h.length);
    for (uint32_t off = 0; off < h.length; off += sizeof page) {
        size_t n = h.length - off < sizeof page ? h.length - off : sizeof page;
        if (ext_flash_read(sizeof h + off, page, n) != 0 || hash_bytes(&sha, page, n) != 0)
            return -1;
    }
    if (wc_Sha256Final(&sha, digest) != 0 || !vendor_signed(digest, h.sig))
        return -1;

    if (MXC_FLC_PageErase(PLUGIN_BASE) != E_NO_ERROR)
        return -1;
    for (uint32_t off = 0; off < h.length; off += sizeof page) {
        size_t n = h.length - off < sizeof page ? h.length - off : sizeof page;
        if (ext_flash_read(sizeof h + off, page, n) != 0)
            return -1;
        if (MXC_FLC_Write(PLUGIN_BASE + off, (uint32_t)n, page) != E_NO_ERROR) // expect: verify-toctou
            return -1;
    }
    return set_plugin_version(h.version);
}

int ok_plugin_install(void)
{
    static uint32_t image[PLUGIN_MAX / 4];
    plugin_hdr_t h;
    wc_Sha256 sha;
    uint8_t digest[32];

    if (ext_flash_read(0, &h, sizeof h) != 0 || h.length > sizeof image || (h.length & 15u))
        return -1;
    if (h.version <= plugin_version())
        return -1;
    if (ext_flash_read(sizeof h, image, h.length) != 0)
        return -1;

    wc_InitSha256(&sha);
    hash_bytes(&sha, &h.version, sizeof h.version);
    hash_bytes(&sha, &h.length, sizeof h.length);
    hash_bytes(&sha, image, h.length);
    if (wc_Sha256Final(&sha, digest) != 0 || !vendor_signed(digest, h.sig))
        return -1;

    if (MXC_FLC_PageErase(PLUGIN_BASE) != E_NO_ERROR ||
        MXC_FLC_Write(PLUGIN_BASE, h.length, image) != E_NO_ERROR)
        return -1;
    return set_plugin_version(h.version);
}

int bad_pair_reader(const uint8_t *nonce, size_t n)
{
    static const uint8_t pairing_key[32] = "r3ad3r-pair1ng-k3y-2024-rev-B!!";
    Hmac h;
    uint8_t mac[WC_SHA256_DIGEST_SIZE];
    int rc;

    if (wc_HmacInit(&h, NULL, INVALID_DEVID) != 0)
        return -1;
    rc = wc_HmacSetKey(&h, WC_SHA256, pairing_key, sizeof pairing_key); // expect: hardcoded-key
    if (rc == 0)
        rc = wc_HmacUpdate(&h, nonce, (word32)n);
    if (rc == 0)
        rc = wc_HmacFinal(&h, mac);
    wc_HmacFree(&h);
    if (rc == 0)
        port_write(mac, sizeof mac);
    return rc;
}

static int wrap_with_pin(const uint8_t *pin, size_t pin_len, const uint8_t *salt, int rounds)
{
    uint8_t kek[16], iv[12];
    int rc = -1;

    if (wc_PBKDF2(kek, pin, (int)pin_len, salt, 16, rounds, sizeof kek, WC_SHA256) == 0 &&
        MXC_TRNG_Random(iv, sizeof iv) == E_NO_ERROR)
        rc = gcm_send(kek, iv, reader_key_tx, sizeof reader_key_tx);
    scrub(kek, sizeof kek);
    return rc;
}

int bad_export_with_pin(const uint8_t *pin, size_t pin_len, const uint8_t salt[16])
{
    uint8_t kek[16], iv[12];
    int rc = -1;

    if (pin_len < 6 || pin_len > 12)
        return -1;
    if (wc_PBKDF2(kek, pin, (int)pin_len, salt, 16, 10, sizeof kek, WC_SHA256) == 0 && // expect: weak-kdf
        MXC_TRNG_Random(iv, sizeof iv) == E_NO_ERROR)
        rc = gcm_send(kek, iv, reader_key_tx, sizeof reader_key_tx);
    scrub(kek, sizeof kek);
    return rc;
}

int ok_export_with_pin(const uint8_t *pin, size_t pin_len, const uint8_t salt[16])
{
    if (pin_len < 6 || pin_len > 12)
        return -1;
    return wrap_with_pin(pin, pin_len, salt, 310000);
}

void bad_issue_ticket(uint8_t ticket[16])
{
    for (int i = 0; i < 16; i++)
        ticket[i] = (uint8_t)(rand() & 0xff); // expect: weak-rng
    port_write(ticket, 16);
}

int ok_issue_ticket(uint8_t ticket[16])
{
    if (MXC_TRNG_Random(ticket, 16) != E_NO_ERROR) {
        memset(ticket, 0, 16);
        return -1;
    }
    port_write(ticket, 16);
    return 0;
}
