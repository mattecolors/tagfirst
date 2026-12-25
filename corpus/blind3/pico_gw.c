/* HVAC gateway, RP2040 + W5500, lwIP callbacks, BearSSL primitives. */
#include "fw.h"

#define TAG_LEN    16u
#define IV_LEN     12u
#define FRAME_MAX  1024u
#define APPLET_MAX 8192u
#define LOG_WARN   2

typedef struct PACKED { uint8_t type; uint32_t ctr; uint8_t iv[IV_LEN]; int16_t setpoint_cdeg; uint8_t mode; uint8_t tag[TAG_LEN]; } sp_msg_t;
typedef struct PACKED { uint32_t len; uint8_t digest[32]; uint8_t sig[64]; } applet_hdr_t;
typedef enum { GW_OK = 0, GW_BAD_LEN = -1, GW_BAD_TAG = -2, GW_BAD_SIG = -3, GW_IO = -4, GW_REPLAY = -5 } gw_err_t;

void gw_log(int lvl, const char *fmt, ...);
bool tcp_take(void *dst, size_t n);
uint32_t dma_crc32(const uint8_t *p, size_t n);
void hvac_set(int16_t cdeg, uint8_t mode);
void bacnet_forward(const uint8_t *p, size_t n);
extern const br_ec_public_key g_release_pk;

static struct { uint8_t key[16]; uint32_t last_ctr; } s_link;
static uint8_t s_applet[APPLET_MAX] __attribute__((aligned(4)));

static void gcm_open(br_gcm_context *gc, br_aes_ct_ctr_keys *bc, sp_msg_t *m)
{
    br_aes_ct_ctr_init(bc, s_link.key, sizeof s_link.key);
    br_gcm_init(gc, &bc->vtable, br_ghash_ctmul32);
    br_gcm_reset(gc, m->iv, IV_LEN);
    br_gcm_aad_inject(gc, m, offsetof(sp_msg_t, iv));
    br_gcm_flip(gc);
    br_gcm_run(gc, 0, &m->setpoint_cdeg, 3);
}

gw_err_t bad_gw_setpoint(const uint8_t *p, size_t n)
{
    br_aes_ct_ctr_keys bc;
    br_gcm_context gc;
    sp_msg_t m;

    if (n != sizeof m)
        return GW_BAD_LEN;
    memcpy(&m, p, sizeof m);
    gcm_open(&gc, &bc, &m);
    crypto_wipe(&bc, sizeof bc);
    crypto_wipe(&gc, sizeof gc);
    if (m.ctr <= s_link.last_ctr)
        return GW_REPLAY;
    s_link.last_ctr = m.ctr;
    hvac_set(m.setpoint_cdeg, m.mode); // expect: unauth-crypto
    return GW_OK;
}

gw_err_t ok_gw_setpoint(const uint8_t *p, size_t n)
{
    br_aes_ct_ctr_keys bc;
    br_gcm_context gc;
    sp_msg_t m;
    uint32_t good;

    if (n != sizeof m)
        return GW_BAD_LEN;
    memcpy(&m, p, sizeof m);
    gcm_open(&gc, &bc, &m);
    good = br_gcm_check_tag(&gc, m.tag);
    crypto_wipe(&bc, sizeof bc);
    crypto_wipe(&gc, sizeof gc);
    if (!good)
        return GW_BAD_TAG;
    if (m.ctr <= s_link.last_ctr)
        return GW_REPLAY;
    s_link.last_ctr = m.ctr;
    hvac_set(m.setpoint_cdeg, m.mode);
    return GW_OK;
}

static gw_err_t applet_fetch(applet_hdr_t *h, uint8_t dg[32])
{
    br_sha256_context sc;

    if (!tcp_take(h, sizeof *h))
        return GW_IO;
    if (h->len < 4 || h->len > APPLET_MAX)
        return GW_BAD_LEN;
    if (!tcp_take(s_applet, h->len))
        return GW_IO;
    br_sha256_init(&sc);
    br_sha256_update(&sc, s_applet, h->len);
    br_sha256_out(&sc, dg);
    return GW_OK;
}

gw_err_t bad_gw_run_applet(void)
{
    applet_hdr_t h;
    uint8_t dg[32];
    gw_err_t e = applet_fetch(&h, dg);

    if (e != GW_OK)
        return e;
    if (memcmp(dg, h.digest, sizeof dg) != 0)
        return GW_IO;
    ((void (*)(void))((uintptr_t)s_applet | 1u))(); // expect: unverified-image
    return GW_OK;
}

gw_err_t ok_gw_run_applet(void)
{
    applet_hdr_t h;
    uint8_t dg[32];
    gw_err_t e = applet_fetch(&h, dg);

    if (e != GW_OK)
        return e;
    if (br_ecdsa_i31_vrfy_raw(br_ec_get_default(), dg, sizeof dg, &g_release_pk, h.sig, sizeof h.sig) != 1)
        return GW_BAD_SIG;
    ((void (*)(void))((uintptr_t)s_applet | 1u))();
    return GW_OK;
}

/* Frame: crc32 (little endian) | payload. */
gw_err_t bad_gw_frame(const uint8_t *frm, uint16_t flen)
{
    uint32_t want;
    size_t body;

    if (flen > FRAME_MAX)
        return GW_BAD_LEN;
    memcpy(&want, frm, sizeof want);
    body = (size_t)flen - sizeof want;
    if (dma_crc32(frm + sizeof want, body) != want) // expect: length-overflow
        return GW_IO;
    bacnet_forward(frm + sizeof want, body);
    return GW_OK;
}

gw_err_t ok_gw_frame(const uint8_t *frm, uint16_t flen)
{
    uint32_t want;
    size_t body;

    if (flen > FRAME_MAX || flen <= sizeof want)
        return GW_BAD_LEN;
    memcpy(&want, frm, sizeof want);
    body = (size_t)flen - sizeof want;
    if (dma_crc32(frm + sizeof want, body) != want)
        return GW_IO;
    bacnet_forward(frm + sizeof want, body);
    return GW_OK;
}

void bad_gw_on_hello(const uint8_t *p, size_t n)
{
    char banner[48];
    size_t k = MIN(n, sizeof banner - 1);

    memcpy(banner, p, k);
    banner[k] = '\0';
    gw_log(LOG_WARN, "peer up, %u bytes", (unsigned)n);
    gw_log(LOG_WARN, banner); // expect: format-string
}
