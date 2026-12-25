/* Gateway uplink: framing and protection with BearSSL. */
#include "fw.h"

extern int net_send(const void *p, size_t n);
extern void relay_apply(const uint8_t *p, size_t n);
extern uint32_t board_ticks(void);

#define IV_LEN   12
#define GTAG_LEN 16
#define BODY_MAX 128

static br_aes_ct_ctr_keys report_keys, cmd_keys, bulk_keys;   /* set up at boot */
static br_hmac_key_context mac_kc;
static br_hmac_context mac_ctx;
static br_hmac_drbg_context drbg;
static br_gcm_context gcm;
static uint8_t bulk_mac_key[32];      /* loaded at boot */
static uint8_t drbg_ready;

static int tag_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    unsigned diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= a[i] ^ b[i];
    return diff == 0;
}

static void gcm_begin(br_aes_ct_ctr_keys *k, const uint8_t *iv)
{
    br_gcm_init(&gcm, &k->vtable, br_ghash_ctmul32);
    br_gcm_reset(&gcm, iv, IV_LEN);
    br_gcm_flip(&gcm);
}

int ok_gateway_rng_init(void)
{
    br_prng_seeder seed = br_prng_seeder_system(NULL);

    br_hmac_drbg_init(&drbg, &br_sha256_vtable, NULL, 0);
    if (seed == 0 || !seed(&drbg.vtable))
        return -1;
    drbg_ready = 1;
    return 0;
}

int bad_send_report(const uint8_t *data, size_t n)
{
    uint8_t pkt[IV_LEN + BODY_MAX];

    if (!drbg_ready || n > BODY_MAX)
        return -1;
    br_hmac_drbg_generate(&drbg, pkt, IV_LEN);
    memcpy(pkt + IV_LEN, data, n);
    br_aes_ct_ctr_run(&report_keys, pkt, 1, pkt + IV_LEN, n); // expect: unauth-crypto
    return net_send(pkt, IV_LEN + n);
}

/* frame: iv | ciphertext | tag */
int bad_on_command(uint8_t *frame, size_t len)
{
    if (len < IV_LEN + GTAG_LEN || len > IV_LEN + BODY_MAX + GTAG_LEN)
        return -1;
    size_t n = len - IV_LEN - GTAG_LEN;
    uint8_t *body = frame + IV_LEN;

    gcm_begin(&cmd_keys, frame);
    br_gcm_run(&gcm, 0, body, n);
    br_gcm_check_tag(&gcm, body + n); // expect: verify-ignored
    relay_apply(body, n);
    return 0;
}

int ok_on_command(uint8_t *frame, size_t len)
{
    if (len < IV_LEN + GTAG_LEN || len > IV_LEN + BODY_MAX + GTAG_LEN)
        return -1;
    size_t n = len - IV_LEN - GTAG_LEN;
    uint8_t *body = frame + IV_LEN;

    gcm_begin(&cmd_keys, frame);
    br_gcm_run(&gcm, 0, body, n);
    uint32_t good = br_gcm_check_tag(&gcm, body + n);
    if (good)
        relay_apply(body, n);
    else
        memset(body, 0, n);
    return good ? 0 : -1;
}

/* frame: iv(12) | ciphertext | hmac-sha256(32), tag covers iv and ciphertext */
int ok_on_bulk_command(uint8_t *frame, size_t len)
{
    uint8_t calc[32];

    if (len < IV_LEN + 32 || len > IV_LEN + BODY_MAX + 32)
        return -1;
    size_t n = len - IV_LEN - 32;

    br_hmac_key_init(&mac_kc, &br_sha256_vtable, bulk_mac_key, sizeof bulk_mac_key);
    br_hmac_init(&mac_ctx, &mac_kc, 0);
    br_hmac_update(&mac_ctx, frame, IV_LEN + n);
    br_hmac_out(&mac_ctx, calc);
    if (!tag_equal(calc, frame + IV_LEN + n, sizeof calc))
        return -1;

    br_aes_ct_ctr_run(&bulk_keys, frame, 1, frame + IV_LEN, n);
    relay_apply(frame + IV_LEN, n);
    return 0;
}

int bad_sign_heartbeat(uint32_t uptime)
{
    uint8_t pkt[4 + 32];

    memcpy(pkt, &uptime, 4);
    br_hmac_key_init(&mac_kc, &br_sha256_vtable, "gw-heartbeat-secret-01", 22); // expect: hardcoded-key
    br_hmac_init(&mac_ctx, &mac_kc, 0);
    br_hmac_update(&mac_ctx, pkt, 4);
    br_hmac_out(&mac_ctx, pkt + 4);
    return net_send(pkt, sizeof pkt);
}

int bad_new_session_token(uint8_t token[16])
{
    static br_hmac_drbg_context rng;
    uint32_t t = board_ticks();

    br_hmac_drbg_init(&rng, &br_sha256_vtable, &t, sizeof t); // expect: weak-rng
    br_hmac_drbg_generate(&rng, token, 16);
    return net_send(token, 16);
}
