/* Sub-GHz telemetry node. */
#include "fw.h"

#define STORE_SIZE  512
#define EPOCH_ID    3

extern int radio_tx(const uint8_t *buf, size_t n);
extern int sys_csrand_get(void *dst, size_t len);
extern struct nvs_fs radio_fs;

static uint8_t cfg_store[STORE_SIZE];
/* expanded from the provisioned per-device keys at boot */
static struct tc_aes_key_sched_struct tlm_key, evt_key, log_key;
static struct tc_hmac_prng_struct prng;     /* seeded at boot */
static struct tc_aes_key_sched_struct link_sched;

static uint32_t tlm_seq;
static uint32_t boot_epoch;
static uint32_t evt_seq;
static bool epoch_ready;

static uint32_t get_u32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void put_u32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
}

static int ccm_seal(TCAesKeySched_t k, uint8_t nonce[13], const uint8_t *pt, unsigned n,
                    uint8_t *out, unsigned cap)
{
    struct tc_ccm_mode_struct m;
    if (tc_ccm_config(&m, k, nonce, 13, 8) != TC_CRYPTO_SUCCESS)
        return -1;
    return tc_ccm_generation_encryption(out, cap, NULL, 0, pt, n, &m) == TC_CRYPTO_SUCCESS ? 0 : -1;
}

/* call once from main() before any event is sent */
void radio_epoch_init(void)
{
    uint32_t e = 0;
    ssize_t r = nvs_read(&radio_fs, EPOCH_ID, &e, sizeof e);

    if (r != (ssize_t)sizeof e && r != -2)
        return;
    if (e == UINT32_MAX)
        return;
    e++;
    if (nvs_write(&radio_fs, EPOCH_ID, &e, sizeof e) != (ssize_t)sizeof e)
        return;
    boot_epoch = e;
    epoch_ready = true;
}

/* frame: off(4) len(4) data */
void bad_on_cfg_chunk(const uint8_t *frame, size_t frame_len)
{
    if (frame_len < 8)
        return;
    uint32_t off = get_u32(frame);
    uint32_t len = get_u32(frame + 4);
    if (len > frame_len - 8 || len > STORE_SIZE)
        return;
    if (off + len > STORE_SIZE) // expect: length-overflow
        return;
    memcpy(cfg_store + off, frame + 8, len);
}

void ok_on_cfg_chunk(const uint8_t *frame, size_t frame_len)
{
    if (frame_len < 8)
        return;
    uint32_t off = get_u32(frame);
    uint32_t len = get_u32(frame + 4);
    if (len > frame_len - 8 || len > STORE_SIZE)
        return;
    if (off > STORE_SIZE - len)
        return;
    memcpy(cfg_store + off, frame + 8, len);
}

int bad_send_telemetry(const uint8_t sample[12])
{
    uint8_t nonce[13] = { 'T', 'L', 'M' };
    uint8_t pkt[4 + 12 + 8];

    put_u32(nonce + 3, tlm_seq);
    put_u32(pkt, tlm_seq);
    tlm_seq++;
    if (ccm_seal(&tlm_key, nonce, sample, 12, pkt + 4, sizeof pkt - 4) != 0) // expect: nonce-reuse
        return -1;
    return radio_tx(pkt, sizeof pkt);
}

int ok_send_event(const uint8_t event[12])
{
    uint8_t nonce[13] = { 'E', 'V', 'T' };
    uint8_t pkt[8 + 12 + 8];

    if (!epoch_ready || evt_seq == UINT32_MAX)
        return -1;
    evt_seq++;
    put_u32(nonce + 3, boot_epoch);
    put_u32(nonce + 7, evt_seq);
    put_u32(pkt, boot_epoch);
    put_u32(pkt + 4, evt_seq);
    if (ccm_seal(&evt_key, nonce, event, 12, pkt + 8, sizeof pkt - 8) != 0)
        return -1;
    return radio_tx(pkt, sizeof pkt);
}

int bad_send_log(const uint8_t rec[32])
{
    uint8_t iv[TC_AES_BLOCK_SIZE];
    uint8_t out[TC_AES_BLOCK_SIZE + 32];

    if (sys_csrand_get(iv, sizeof iv) != 0)
        return -1;
    if (tc_cbc_mode_encrypt(out, sizeof out, rec, 32, iv, &log_key) != TC_CRYPTO_SUCCESS) // expect: unauth-crypto
        return -1;
    return radio_tx(out, sizeof out);
}

int bad_new_link_key(void)
{
    uint8_t fresh[16];

    tc_hmac_prng_generate(fresh, sizeof fresh, &prng); // expect: rng-ignored
    int ok = tc_aes128_set_encrypt_key(&link_sched, fresh);
    wipe(fresh, sizeof fresh);
    return ok == TC_CRYPTO_SUCCESS ? 0 : -1;
}

int ok_new_link_key(void)
{
    uint8_t fresh[16];
    int rc = -1;

    if (tc_hmac_prng_generate(fresh, sizeof fresh, &prng) == TC_CRYPTO_SUCCESS &&
        tc_aes128_set_encrypt_key(&link_sched, fresh) == TC_CRYPTO_SUCCESS)
        rc = 0;
    wipe(fresh, sizeof fresh);
    return rc;
}
