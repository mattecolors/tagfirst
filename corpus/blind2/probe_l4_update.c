/*
 * Soil probe, cellular variant.
 * STM32L476, bare metal, wolfCrypt 5.x, W25Q stage flash on QUADSPI.
 *
 * Bank 1 runs, bank 2 receives.  The modem task fills the stage flash,
 * the functions here take it from there.
 */
#include "fw.h"

#define STAGE_OFFS        0x00100000u
#define BANK2_BASE        0x08080000u
#define BANK2_SIZE        0x0007F000u
#define FW_MAGIC          0x424F5250u
#define COPY_CHUNK        256u

#define UPLINK_MAX        200u
#define UPLINK_OVERHEAD   (12u + 16u)

enum nv_id { NV_FW_FLOOR = 1, NV_SEQ_TOP, NV_UPLINK_KEY, NV_DATA_KEY, NV_CONFIG };

typedef struct PACKED {
    uint32_t magic;
    uint32_t version;
    uint32_t size;
    uint8_t  sig_len;
    uint8_t  sig[72];
    uint8_t  pad[3];
} fw_hdr_t;

typedef struct {
    uint32_t id;
    uint8_t  bytes[32];
} data_key_t;

extern int  qspi_read(uint32_t offs, void *dst, uint32_t len);
extern int  bank2_erase(void);
extern int  bank2_program(uint32_t offs, const void *src, uint32_t len);
extern void bank_swap_and_reset(void);
extern int  nv_read(enum nv_id id, void *dst, uint32_t len);
extern int  nv_write(enum nv_id id, const void *src, uint32_t len);
extern void dbg_printf(const char *fmt, ...);
extern const uint8_t g_dev_eui[8];

static ecc_key s_release_key;
static ecc_key s_cfg_key;
static Aes     s_uplink_aes;
static Aes     s_data_aes;
static WC_RNG  s_rng;

static uint32_t s_uplink_seq;
static uint32_t s_seq_next, s_seq_limit;

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* Provisioned once in the factory, lives as long as the probe does. */
int uplink_crypto_init(void)
{
    uint8_t key[32];
    int rc = nv_read(NV_UPLINK_KEY, key, sizeof key);

    if (rc == 0)
        rc = wc_AesInit(&s_uplink_aes, NULL, INVALID_DEVID);
    if (rc == 0)
        rc = wc_AesGcmSetKey(&s_uplink_aes, key, sizeof key);
    wc_ForceZero(key, sizeof key);
    return rc;
}

static int hdr_sane(const fw_hdr_t *h)
{
    return h->magic == FW_MAGIC && h->size >= 512u && h->size <= BANK2_SIZE - sizeof *h &&
           h->sig_len <= sizeof h->sig;
}

static int digest_begin(wc_Sha256 *sha, const fw_hdr_t *h)
{
    int rc = wc_InitSha256(sha);
    if (rc == 0)
        rc = wc_Sha256Update(sha, (const byte *)h, offsetof(fw_hdr_t, sig_len));
    return rc;
}

static int release_sig_ok(const fw_hdr_t *h, const uint8_t digest[32])
{
    int good = 0;
    int rc = wc_ecc_verify_hash(h->sig, h->sig_len, digest, WC_SHA256_DIGEST_SIZE, &good, &s_release_key);

    return rc == 0 && good == 1;
}

static int bank2_digest(const fw_hdr_t *h, uint8_t digest[32])
{
    wc_Sha256 sha;
    int rc = digest_begin(&sha, h);

    if (rc == 0)
        rc = wc_Sha256Update(&sha, (const byte *)(BANK2_BASE + sizeof *h), h->size);
    if (rc == 0)
        rc = wc_Sha256Final(&sha, digest);
    wc_Sha256Free(&sha);
    return rc;
}

int bad_update_from_stage(void)
{
    fw_hdr_t  h;
    wc_Sha256 sha;
    uint8_t   buf[COPY_CHUNK], digest[32];
    uint32_t  floor_ver, done, n;

    if (qspi_read(STAGE_OFFS, &h, sizeof h) != 0 || !hdr_sane(&h))
        return -1;
    if (nv_read(NV_FW_FLOOR, &floor_ver, sizeof floor_ver) != 0 || h.version <= floor_ver)
        return -2;

    if (digest_begin(&sha, &h) != 0)
        return -3;
    for (done = 0; done < h.size; done += n) {
        n = h.size - done < sizeof buf ? h.size - done : sizeof buf;
        if (qspi_read(STAGE_OFFS + sizeof h + done, buf, n) != 0 || wc_Sha256Update(&sha, buf, n) != 0)
            return -3;
    }
    if (wc_Sha256Final(&sha, digest) != 0 || !release_sig_ok(&h, digest))
        return -4;

    if (bank2_erase() != 0 || bank2_program(0, &h, sizeof h) != 0)
        return -5;
    for (done = 0; done < h.size; done += n) {
        n = h.size - done < sizeof buf ? h.size - done : sizeof buf;
        if (qspi_read(STAGE_OFFS + sizeof h + done, buf, n) != 0) // expect: verify-toctou
            return -5;
        if (bank2_program(sizeof h + done, buf, n) != 0)
            return -5;
    }
    if (nv_write(NV_FW_FLOOR, &h.version, sizeof h.version) != 0)
        return -6;
    bank_swap_and_reset();
    return 0;
}

int ok_update_from_stage(void)
{
    fw_hdr_t h;
    uint8_t  buf[COPY_CHUNK], digest[32];
    uint32_t floor_ver, done, n;

    if (qspi_read(STAGE_OFFS, &h, sizeof h) != 0 || !hdr_sane(&h))
        return -1;
    if (nv_read(NV_FW_FLOOR, &floor_ver, sizeof floor_ver) != 0 || h.version <= floor_ver)
        return -2;

    if (bank2_erase() != 0 || bank2_program(0, &h, sizeof h) != 0)
        return -5;
    for (done = 0; done < h.size; done += n) {
        n = h.size - done < sizeof buf ? h.size - done : sizeof buf;
        if (qspi_read(STAGE_OFFS + sizeof h + done, buf, n) != 0 ||
            bank2_program(sizeof h + done, buf, n) != 0)
            return -5;
    }

    /* Bank 2 is not executable until the swap; the digest covers what sits there now. */
    if (bank2_digest(&h, digest) != 0 || !release_sig_ok(&h, digest)) {
        (void)bank2_erase();
        return -4;
    }
    if (nv_write(NV_FW_FLOOR, &h.version, sizeof h.version) != 0)
        return -6;
    bank_swap_and_reset();
    return 0;
}

/* Bank 2 was filled by the service adapter; finish the job. */
int bad_activate_bank2(void)
{
    const fw_hdr_t *h = (const fw_hdr_t *)BANK2_BASE;
    uint8_t digest[32];

    if (!hdr_sane(h)) {
        dbg_printf("bank2: no image\r\n");
        return -1;
    }
    if (bank2_digest(h, digest) != 0)
        return -3;
    if (!release_sig_ok(h, digest)) {
        dbg_printf("bank2: bad signature\r\n");
        return -4;
    }
    dbg_printf("bank2: v%u.%u, %u bytes\r\n", (unsigned)(h->version >> 16),
               (unsigned)(h->version & 0xFFFFu), (unsigned)h->size);
    bank_swap_and_reset(); // expect: rollback
    return 0;
}

/* Frame: iv[12] | ciphertext | tag[16].  Returns the frame length. */
int bad_uplink_seal(const uint8_t *pt, uint16_t len, uint8_t *frame, uint16_t cap)
{
    uint8_t *iv = frame, *ct = frame + 12;

    if (len > UPLINK_MAX || cap < len + UPLINK_OVERHEAD)
        return -1;
    memcpy(iv, g_dev_eui, 8);
    put_be32(iv + 8, s_uplink_seq++); // expect: nonce-reuse
    if (wc_AesGcmEncrypt(&s_uplink_aes, ct, pt, len, iv, 12, ct + len, 16, NULL, 0) != 0)
        return -2;
    return (int)(len + UPLINK_OVERHEAD);
}

#define SEQ_STRIDE 512u

/* Numbers are handed out from a block that was reserved in flash beforehand. */
static int seq_take(uint32_t *out)
{
    if (s_seq_next == s_seq_limit) {
        uint32_t top;

        if (nv_read(NV_SEQ_TOP, &top, sizeof top) != 0 || top > UINT32_MAX - SEQ_STRIDE)
            return -1;
        s_seq_next = top;
        top += SEQ_STRIDE;
        if (nv_write(NV_SEQ_TOP, &top, sizeof top) != 0) {
            s_seq_next = s_seq_limit;
            return -1;
        }
        s_seq_limit = top;
    }
    *out = s_seq_next++;
    return 0;
}

int ok_uplink_seal(const uint8_t *pt, uint16_t len, uint8_t *frame, uint16_t cap)
{
    uint8_t *iv = frame, *ct = frame + 12;
    uint32_t seq;

    if (len > UPLINK_MAX || cap < len + UPLINK_OVERHEAD)
        return -1;
    if (seq_take(&seq) != 0)
        return -3;
    memcpy(iv, g_dev_eui, 8);
    put_be32(iv + 8, seq);
    if (wc_AesGcmEncrypt(&s_uplink_aes, ct, pt, len, iv, 12, ct + len, 16, NULL, 0) != 0)
        return -2;
    return (int)(len + UPLINK_OVERHEAD);
}

int bad_rotate_data_key(data_key_t *dk)
{
    int rc;

    dk->id++;
    wc_RNG_GenerateBlock(&s_rng, dk->bytes, sizeof dk->bytes); // expect: rng-ignored
    rc = nv_write(NV_DATA_KEY, dk, sizeof *dk);
    if (rc == 0)
        rc = wc_AesGcmSetKey(&s_data_aes, dk->bytes, sizeof dk->bytes);
    return rc;
}

int ok_rotate_data_key(data_key_t *dk)
{
    int rc = wc_RNG_GenerateBlock(&s_rng, dk->bytes, sizeof dk->bytes);

    if (rc != 0) {
        wc_ForceZero(dk->bytes, sizeof dk->bytes);
        return rc;
    }
    dk->id++;
    rc = nv_write(NV_DATA_KEY, dk, sizeof *dk);
    if (rc == 0)
        rc = wc_AesGcmSetKey(&s_data_aes, dk->bytes, sizeof dk->bytes);
    return rc;
}

typedef struct PACKED {
    uint32_t serial;
    uint16_t sample_min;
    uint16_t report_min;
    char     apn[32];
} probe_cfg_t;

typedef struct PACKED {
    probe_cfg_t cfg;
    uint8_t     sig_len;
    uint8_t     sig[72];
} cfg_msg_t;

static int cfg_commit(const probe_cfg_t *cfg)
{
    probe_cfg_t cur;

    if (nv_read(NV_CONFIG, &cur, sizeof cur) != 0 || cfg->serial <= cur.serial)
        return -5;
    if (cfg->sample_min == 0 || cfg->report_min < cfg->sample_min)
        return -6;
    return nv_write(NV_CONFIG, cfg, sizeof *cfg);
}

int bad_apply_remote_config(const cfg_msg_t *m)
{
    wc_Sha256 sha;
    uint8_t   digest[32];
    int       rc, match = 0;

    if (m->sig_len > sizeof m->sig)
        return -1;
    rc = wc_InitSha256(&sha);
    if (rc == 0)
        rc = wc_Sha256Update(&sha, (const byte *)&m->cfg, sizeof m->cfg);
    if (rc == 0)
        rc = wc_Sha256Final(&sha, digest);
    if (rc == 0)
        rc = wc_ecc_verify_hash(m->sig, m->sig_len, digest, sizeof digest, &match, &s_cfg_key); // expect: verify-ignored
    if (rc != 0)
        return rc;
    return cfg_commit(&m->cfg);
}

int ok_apply_remote_config(const cfg_msg_t *m)
{
    wc_Sha256 sha;
    uint8_t   digest[32];
    int       rc, match = 0;

    if (m->sig_len > sizeof m->sig)
        return -1;
    rc = wc_InitSha256(&sha);
    if (rc == 0)
        rc = wc_Sha256Update(&sha, (const byte *)&m->cfg, sizeof m->cfg);
    if (rc == 0)
        rc = wc_Sha256Final(&sha, digest);
    if (rc == 0)
        rc = wc_ecc_verify_hash(m->sig, m->sig_len, digest, sizeof digest, &match, &s_cfg_key);
    if (rc == 0 && !match)
        rc = -4;
    return rc != 0 ? rc : cfg_commit(&m->cfg);
}
