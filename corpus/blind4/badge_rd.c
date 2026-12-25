/* badge_rd.c -- wall reader, ThreadX on Cortex-M0+, BearSSL
 *
 * Card flow: select -> challenge -> credential -> decide.
 * A credential is 32 bytes, encrypted per site; the card never sees plaintext.
 */
#include "fw.h"

#define CRED_LEN        32
#define CARD_UID_LEN    7
#define SE_SLOT_VISITOR 4

#define APDU_EXT_AUTH   0x82
#define APDU_VISIT_AUTH 0x84

struct credential {
    uint32_t facility;
    uint32_t number;
    uint32_t not_after;
    uint8_t  doors[16];     /* bitmap */
    uint32_t spare;
};

struct reader {
    unsigned door;
    uint32_t facility;
    uint8_t  cred_key[16];  /* loaded from the SE when the site is configured */
    uint8_t  mac_key[32];
    uint8_t  challenge[16];
    ULONG    deadline;
};

/* grant or not, for a decoded credential */
static int decide(const struct reader *r, const struct credential *c)
{
    if (c->facility != r->facility)
        return -EACCES;
    if (c->not_after < rtc_epoch())
        return -ETIME;
    if (r->door >= 128 || !(c->doors[r->door / 8] & (1u << (r->door % 8))))
        return -EACCES;
    strike_release(r->door, 5000);
    return 0;
}

/* blob: iv[16] | ct[32] */
int bad_badge_present(struct reader *r, const uint8_t *blob, size_t len)
{
    br_aes_ct_cbcdec_keys aes;
    struct credential c;
    uint8_t iv[16];

    if (len != sizeof(iv) + CRED_LEN)
        return -EINVAL;
    memcpy(iv, blob, sizeof(iv));
    memcpy(&c, blob + sizeof(iv), CRED_LEN);

    br_aes_ct_cbcdec_init(&aes, r->cred_key, sizeof(r->cred_key));
    br_aes_ct_cbcdec_run(&aes, iv, &c, CRED_LEN); // expect: unauth-crypto
    secure_bzero(&aes, sizeof(aes));

    return decide(r, &c);
}

/* second generation cards: iv[16] | ct[32] | hmac[32] */
int ok_badge_present_g2(struct reader *r, const uint8_t *blob, size_t len)
{
    br_aes_ct_cbcdec_keys aes;
    br_hmac_key_context kc;
    br_hmac_context hc;
    struct credential c;
    uint8_t iv[16], mac[32];
    const size_t body = sizeof(iv) + CRED_LEN;

    if (len != body + sizeof(mac))
        return -EINVAL;

    br_hmac_key_init(&kc, &br_sha256_vtable, r->mac_key, sizeof(r->mac_key));
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, blob, body);
    br_hmac_out(&hc, mac);
    secure_bzero(&kc, sizeof(kc));
    secure_bzero(&hc, sizeof(hc));
    if (!ct_memeq(mac, blob + body, sizeof(mac)))
        return -EBADMSG;

    memcpy(iv, blob, sizeof(iv));
    memcpy(&c, blob + sizeof(iv), CRED_LEN);
    br_aes_ct_cbcdec_init(&aes, r->cred_key, sizeof(r->cred_key));
    br_aes_ct_cbcdec_run(&aes, iv, &c, CRED_LEN);
    secure_bzero(&aes, sizeof(aes));

    return decide(r, &c);
}

static void hmac_uid(const void *key, size_t key_len, const uint8_t uid[CARD_UID_LEN], uint8_t out[32])
{
    br_hmac_key_context kc;
    br_hmac_context hc;

    br_hmac_key_init(&kc, &br_sha256_vtable, key, key_len);
    br_hmac_init(&hc, &kc, 0);
    br_hmac_update(&hc, uid, CARD_UID_LEN);
    br_hmac_out(&hc, out);
    secure_bzero(&kc, sizeof(kc));
    secure_bzero(&hc, sizeof(hc));
}

/* Key a staff card authenticates with. Caller wipes card_key. */
int bad_staff_card_key(const uint8_t uid[CARD_UID_LEN], uint8_t card_key[32])
{
    static const char master[] = "Vq8-rT41xLz0_mKe7uWd2"; // expect: hardcoded-key

    if (uid[0] == 0x08)         /* random UID, phone emulating a card */
        return -ENOTSUP;
    hmac_uid(master, sizeof(master) - 1, uid, card_key);
    return 0;
}

/* Key a visitor card authenticates with. Caller wipes card_key. */
int ok_visitor_card_key(const uint8_t uid[CARD_UID_LEN], uint8_t card_key[32])
{
    uint8_t master[32];
    int rc;

    if (uid[0] == 0x08)
        return -ENOTSUP;
    rc = se_read_key(SE_SLOT_VISITOR, master, sizeof(master));
    if (rc == 0)
        hmac_uid(master, sizeof(master), uid, card_key);
    secure_bzero(master, sizeof(master));
    return rc ? -EIO : 0;
}

static int send_challenge(struct reader *r, uint8_t ins)
{
    uint8_t apdu[5 + 16] = { 0x80, ins, 0x00, 0x00, 16 };
    uint8_t sw[2];

    memcpy(apdu + 5, r->challenge, 16);
    r->deadline = tx_time_get() + 50;
    if (nfc_transceive(apdu, sizeof(apdu), sw, sizeof(sw)) != 2)
        return -EIO;
    return (sw[0] == 0x90 && sw[1] == 0x00) ? 0 : -EPROTO;
}

int bad_staff_challenge(struct reader *r)
{
    uint32_t x = (uint32_t)tx_time_get();
    int i;

    for (i = 0; i < 16; i++) {
        x = x * 1664525u + 1013904223u; // expect: weak-rng
        r->challenge[i] = (uint8_t)(x >> 24);
    }
    return send_challenge(r, APDU_EXT_AUTH);
}

int ok_visitor_challenge(struct reader *r)
{
    br_hmac_drbg_context rng;
    uint8_t seed[32];

    if (trng_read(seed, sizeof(seed)) != 0) {
        secure_bzero(seed, sizeof(seed));
        return -EIO;
    }
    br_hmac_drbg_init(&rng, &br_sha256_vtable, seed, sizeof(seed));
    secure_bzero(seed, sizeof(seed));
    br_hmac_drbg_generate(&rng, r->challenge, sizeof(r->challenge));
    secure_bzero(&rng, sizeof(rng));
    return send_challenge(r, APDU_VISIT_AUTH);
}
