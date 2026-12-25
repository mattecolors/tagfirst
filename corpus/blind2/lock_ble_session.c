/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Cylinder lock, nRF52832, Zephyr + TinyCrypt.
 * GATT control point and the 868 MHz key fob both end up in here.
 */
#include "fw.h"

#define CTRL_NONCE_LEN   13
#define CTRL_TAG_LEN     8
#define CTRL_PT_MAX      32
#define FOB_FRAME_LEN    (4 + 2 + TC_AES_KEY_SIZE)
#define RMT_TAG_LEN      4
#define RMT_BODY_LEN     10

enum lock_op { OP_LOCK = 0x11, OP_UNLOCK = 0x12, OP_LATCH = 0x13, OP_AUTOLOCK = 0x20 };

struct lock_session {
    struct tc_aes_key_sched_struct sched;
    uint8_t  nonce_base[CTRL_NONCE_LEN - 4];
    uint32_t rx_ctr;
    uint32_t handle;
    bool     up;
};

struct fob_slot {
    uint8_t  key[TC_AES_KEY_SIZE];
    uint32_t last_ctr;
};

extern int  bolt_drive(enum lock_op op);
extern int  autolock_set(uint8_t seconds);
extern int  fob_ctr_store(const struct fob_slot *slot);
extern int  rmt_ctr_check_and_store(uint32_t ctr);
extern const uint8_t g_rmt_key[32];

static uint32_t get_le32(const uint8_t *p)
{
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void burn(void *p, size_t n)
{
    volatile uint8_t *v = p;

    while (n--)
        *v++ = 0;
}

static int run_op(const uint8_t *pt, unsigned int len)
{
    if (len < 1)
        return -EINVAL;
    switch (pt[0]) {
    case OP_LOCK:
    case OP_UNLOCK:
    case OP_LATCH:
        return bolt_drive((enum lock_op)pt[0]);
    case OP_AUTOLOCK:
        return len == 2 ? autolock_set(pt[1]) : -EINVAL;
    default:
        return -EINVAL;
    }
}

/* ctr(4) | ciphertext | tag(8) */
int bad_on_control_write(struct lock_session *s, const uint8_t *buf, uint16_t len)
{
    struct tc_ccm_mode_struct ccm;
    uint8_t  nonce[CTRL_NONCE_LEN], pt[CTRL_PT_MAX];
    uint32_t ctr;

    if (!s->up || len < 4 + CTRL_TAG_LEN + 1 || len > 4 + CTRL_PT_MAX + CTRL_TAG_LEN)
        return -EMSGSIZE;
    ctr = get_le32(buf);
    if (ctr <= s->rx_ctr)
        return -EACCES;

    memcpy(nonce, s->nonce_base, sizeof s->nonce_base);
    memcpy(nonce + sizeof s->nonce_base, buf, 4);
    if (tc_ccm_config(&ccm, &s->sched, nonce, sizeof nonce, CTRL_TAG_LEN) != TC_CRYPTO_SUCCESS)
        return -EIO;
    tc_ccm_decryption_verification(pt, sizeof pt, buf, 4, buf + 4, len - 4, &ccm); // expect: verify-ignored
    s->rx_ctr = ctr;
    return run_op(pt, len - 4u - CTRL_TAG_LEN);
}

int ok_on_control_write(struct lock_session *s, const uint8_t *buf, uint16_t len)
{
    struct tc_ccm_mode_struct ccm;
    uint8_t  nonce[CTRL_NONCE_LEN], pt[CTRL_PT_MAX];
    uint32_t ctr;

    if (!s->up || len < 4 + CTRL_TAG_LEN + 1 || len > 4 + CTRL_PT_MAX + CTRL_TAG_LEN)
        return -EMSGSIZE;
    ctr = get_le32(buf);
    if (ctr <= s->rx_ctr)
        return -EACCES;

    memcpy(nonce, s->nonce_base, sizeof s->nonce_base);
    memcpy(nonce + sizeof s->nonce_base, buf, 4);
    if (!tc_ccm_config(&ccm, &s->sched, nonce, sizeof nonce, CTRL_TAG_LEN) ||
        !tc_ccm_decryption_verification(pt, sizeof pt, buf, 4, buf + 4, len - 4, &ccm)) {
        LOG_WRN("ctrl: drop %u\n", (unsigned)ctr);
        return -EACCES;
    }
    s->rx_ctr = ctr;
    return run_op(pt, len - 4u - CTRL_TAG_LEN);
}

static int fob_cmac(const struct fob_slot *slot, const uint8_t *frame, uint8_t out[16])
{
    struct tc_aes_key_sched_struct sched;
    struct tc_cmac_struct st;
    int ok = tc_cmac_setup(&st, slot->key, &sched) && tc_cmac_update(&st, frame, 6) && tc_cmac_final(out, &st);

    burn(&sched, sizeof sched);
    burn(&st, sizeof st);
    return ok ? 0 : -EIO;
}

/* ctr(4) | op(1) | battery(1) | cmac(16) */
int bad_on_fob_frame(struct fob_slot *slot, const uint8_t frame[FOB_FRAME_LEN])
{
    uint8_t  want[16];
    uint32_t ctr = get_le32(frame);
    int      i;

    if (ctr <= slot->last_ctr)
        return -EACCES;
    if (fob_cmac(slot, frame, want) != 0)
        return -EIO;
    for (i = 0; i < 16; i++) {
        if (want[i] != frame[6 + i]) // expect: timing-compare
            return -EACCES;
    }
    slot->last_ctr = ctr;
    if (fob_ctr_store(slot) != 0)
        return -EIO;
    return run_op(frame + 4, 1);
}

int ok_on_fob_frame(struct fob_slot *slot, const uint8_t frame[FOB_FRAME_LEN])
{
    uint8_t  want[16], diff = 0;
    uint32_t ctr = get_le32(frame);
    int      i;

    if (ctr <= slot->last_ctr)
        return -EACCES;
    if (fob_cmac(slot, frame, want) != 0)
        return -EIO;
    for (i = 0; i < 16; i++)
        diff |= want[i] ^ frame[6 + i];
    if (diff)
        return -EACCES;
    slot->last_ctr = ctr;
    if (fob_ctr_store(slot) != 0)
        return -EIO;
    return run_op(frame + 4, 1);
}

/* Concierge desk opener: ctr(4) | door(2) | op(1) | rsv(3) | tag */
int bad_on_desk_open(const uint8_t *pkt, uint16_t len, uint16_t my_door)
{
    struct tc_hmac_state_struct h;
    uint8_t mac[TC_SHA256_DIGEST_SIZE];
    int     ok;

    if (len != RMT_BODY_LEN + RMT_TAG_LEN)
        return -EMSGSIZE;
    ok = tc_hmac_set_key(&h, g_rmt_key, sizeof g_rmt_key) && tc_hmac_init(&h) &&
         tc_hmac_update(&h, pkt, RMT_BODY_LEN) && tc_hmac_final(mac, sizeof mac, &h);
    burn(&h, sizeof h);
    if (!ok)
        return -EIO;
    if (_compare(mac, pkt + RMT_BODY_LEN, RMT_TAG_LEN) != 0) // expect: weak-crypto
        return -EACCES;
    if ((pkt[4] | pkt[5] << 8) != my_door)
        return -EINVAL;
    if (rmt_ctr_check_and_store(get_le32(pkt)) != 0)
        return -EACCES;
    return run_op(pkt + 6, 1);
}

static int session_kdf(const uint8_t ltk[16], const uint8_t nc[16], const uint8_t np[16], uint8_t okm[32])
{
    struct tc_hmac_state_struct h;
    int ok = tc_hmac_set_key(&h, ltk, 16) && tc_hmac_init(&h) && tc_hmac_update(&h, "lk1", 3) &&
             tc_hmac_update(&h, nc, 16) && tc_hmac_update(&h, np, 16) && tc_hmac_final(okm, 32, &h);

    burn(&h, sizeof h);
    return ok ? 0 : -EIO;
}

int bad_session_open(struct lock_session *s, const uint8_t ltk[16], const uint8_t nc[16], const uint8_t np[16])
{
    uint8_t okm[32];
    int     err = session_kdf(ltk, nc, np, okm);

    if (err == 0) {
        LOG_HEXDUMP_DBG(okm, TC_AES_KEY_SIZE, "session"); // expect: secret-logged
        memcpy(s->nonce_base, okm + TC_AES_KEY_SIZE, sizeof s->nonce_base);
        err = tc_aes128_set_encrypt_key(&s->sched, okm) ? 0 : -EIO;
    }
    burn(okm, sizeof okm);
    s->rx_ctr = 0;
    s->up = (err == 0);
    return err;
}

int ok_session_open(struct lock_session *s, const uint8_t ltk[16], const uint8_t nc[16], const uint8_t np[16])
{
    uint8_t okm[32];
    int     err = session_kdf(ltk, nc, np, okm);

    if (err == 0) {
        LOG_INF("session %08x, %u byte key\n", (unsigned)s->handle, (unsigned)TC_AES_KEY_SIZE);
        LOG_HEXDUMP_DBG(np, 16, "peer nonce");
        memcpy(s->nonce_base, okm + TC_AES_KEY_SIZE, sizeof s->nonce_base);
        err = tc_aes128_set_encrypt_key(&s->sched, okm) ? 0 : -EIO;
    }
    burn(okm, sizeof okm);
    s->rx_ctr = 0;
    s->up = (err == 0);
    return err;
}

static uint32_t xs32(uint32_t *st)
{
    uint32_t x = *st;

    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return *st = x;
}

/* The phone answers the challenge with an HMAC under the owner key. */
int bad_owner_challenge(uint8_t chal[16])
{
    uint32_t st = (NRF_FICR->DEVICEID[0] ^ k_cycle_get_32()) | 1u; // expect: weak-rng
    int i;

    for (i = 0; i < 16; i += 4) {
        uint32_t w = xs32(&st);
        memcpy(chal + i, &w, 4);
    }
    return 0;
}

int ok_owner_challenge(uint8_t chal[16])
{
    int err = sys_csrand_get(chal, 16);

    if (err) {
        LOG_ERR("entropy: %d\n", err);
        memset(chal, 0, 16);
    }
    return err;
}
