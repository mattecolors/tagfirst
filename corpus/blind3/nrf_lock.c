/* BLE door lock, nRF52832 + S132, TinyCrypt and micro-ecc. */
#include "fw.h"

#define NRF_SUCCESS       0u
#define ATT_MTU           247u
#define DOOR_NAME_LEN     20u
#define CMD_OPEN          0x51u

typedef struct { uint16_t handle; uint8_t op; uint16_t offset; uint16_t len; const uint8_t *data; } gatts_write_t;
typedef struct PACKED { uint8_t cmd; uint8_t door; uint8_t challenge[16]; uint8_t sig[64]; } open_req_t;
typedef struct { volatile uint32_t COUNTER; } NRF_RTC_Type;
typedef struct { volatile uint32_t CUSTOMER[32]; } NRF_UICR_Type;
#define NRF_RTC1 ((NRF_RTC_Type *)0x40011504UL)
#define NRF_UICR ((NRF_UICR_Type *)0x10001080UL)

uint32_t sd_rand_application_vector_get(uint8_t *p_buff, uint8_t length);
uint32_t bolt_drive(uint8_t door);
void adv_set_service_data(const uint8_t *p, uint8_t n);
void app_error_log(uint32_t err);

static struct {
    uint8_t owner_pub[64];
    uint8_t my_priv[32];
    uint8_t session_key[32];
    uint8_t challenge[16];
    bool    challenge_live;
    bool    paired;
} m_lock;
static struct { char name[DOOR_NAME_LEN + 1]; uint8_t name_len; uint8_t flags; } m_door;

static bool sha256_of(const void *p, size_t n, uint8_t out[32])
{
    struct tc_sha256_state_struct s;
    return tc_sha256_init(&s) == TC_CRYPTO_SUCCESS && tc_sha256_update(&s, p, n) == TC_CRYPTO_SUCCESS &&
           tc_sha256_final(out, &s) == TC_CRYPTO_SUCCESS;
}

static bool hmac_of(const uint8_t *key, unsigned klen, const void *p, unsigned n, uint8_t out[32])
{
    struct tc_hmac_state_struct h; /* cleared by tc_hmac_final */
    return tc_hmac_set_key(&h, key, klen) == TC_CRYPTO_SUCCESS && tc_hmac_init(&h) == TC_CRYPTO_SUCCESS &&
           tc_hmac_update(&h, p, n) == TC_CRYPTO_SUCCESS && tc_hmac_final(out, 32, &h) == TC_CRYPTO_SUCCESS;
}

static void burn(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
}

static uint32_t m_lfsr;

static uint32_t lfsr_next(void)
{
    if (m_lfsr == 0)
        m_lfsr = NRF_RTC1->COUNTER | 1u;
    m_lfsr = (m_lfsr >> 1) ^ (-(m_lfsr & 1u) & 0xD0000001u);
    return m_lfsr;
}

uint32_t bad_lock_on_open(const gatts_write_t *w)
{
    open_req_t req;
    uint8_t dg[32];
    uint32_t err;

    if (w->len != sizeof req || !m_lock.challenge_live)
        return 1;
    memcpy(&req, w->data, sizeof req);
    m_lock.challenge_live = false;
    if (req.cmd != CMD_OPEN || memcmp(req.challenge, m_lock.challenge, sizeof req.challenge) != 0)
        return 2;
    if (!sha256_of(&req, offsetof(open_req_t, sig), dg))
        return 3;
    err = uECC_verify(m_lock.owner_pub, dg, sizeof dg, req.sig, uECC_secp256r1()) ? 0 : 4; // expect: verify-ignored
    err = bolt_drive(req.door);
    if (err != NRF_SUCCESS)
        app_error_log(err);
    return err;
}

bool bad_lock_pair(const uint8_t peer_pub[64], const uint8_t transcript[32])
{
    uint8_t z[32]; // expect: secret-not-wiped

    if (!uECC_valid_public_key(peer_pub, uECC_secp256r1()))
        return false;
    if (!uECC_shared_secret(peer_pub, m_lock.my_priv, z, uECC_secp256r1()))
        return false;
    m_lock.paired = hmac_of(z, sizeof z, transcript, 32, m_lock.session_key);
    return m_lock.paired;
}

bool ok_lock_pair(const uint8_t peer_pub[64], const uint8_t transcript[32])
{
    uint8_t z[32];
    bool done = false;

    if (uECC_valid_public_key(peer_pub, uECC_secp256r1()) &&
        uECC_shared_secret(peer_pub, m_lock.my_priv, z, uECC_secp256r1()))
        done = hmac_of(z, sizeof z, transcript, 32, m_lock.session_key);
    burn(z, sizeof z);
    m_lock.paired = done;
    return done;
}

uint8_t bad_lock_challenge(uint8_t *rsp)
{
    for (unsigned i = 0; i < sizeof m_lock.challenge; i += 4) {
        uint32_t w = lfsr_next(); // expect: weak-rng
        memcpy(&m_lock.challenge[i], &w, sizeof w);
    }
    memcpy(rsp, m_lock.challenge, sizeof m_lock.challenge);
    m_lock.challenge_live = true;
    return sizeof m_lock.challenge;
}

uint8_t ok_lock_challenge(uint8_t *rsp)
{
    uint32_t err = sd_rand_application_vector_get(m_lock.challenge, sizeof m_lock.challenge);

    if (err != NRF_SUCCESS) {
        app_error_log(err);
        m_lock.challenge_live = false;
        return 0;
    }
    memcpy(rsp, m_lock.challenge, sizeof m_lock.challenge);
    m_lock.challenge_live = true;
    return sizeof m_lock.challenge;
}

void bad_lock_beacon(uint32_t epoch)
{
    static const uint8_t fleet[16] = { 0x9e, 0x12, 0x4b, 0xc7, 0x30, 0xd8, 0x6f, 0xa1, 0x55, 0x0c, 0xe9, 0x73, 0x28, 0xb4, 0x81, 0xfd }; // expect: hardcoded-key
    struct PACKED { uint32_t epoch; uint8_t tag[16]; } sd;
    uint8_t mac[32];

    if (!hmac_of(fleet, sizeof fleet, &epoch, sizeof epoch, mac))
        return;
    sd.epoch = epoch;
    memcpy(sd.tag, mac, sizeof sd.tag);
    adv_set_service_data((const uint8_t *)&sd, sizeof sd);
}

/* CUSTOMER[0..3] is written per unit by the end-of-line tester. */
void ok_lock_beacon(uint32_t epoch)
{
    struct PACKED { uint32_t epoch; uint8_t tag[16]; } sd;
    uint32_t unit[4];
    uint8_t mac[32];
    bool done;

    for (unsigned i = 0; i < 4; i++)
        unit[i] = NRF_UICR->CUSTOMER[i];
    done = hmac_of((const uint8_t *)unit, sizeof unit, &epoch, sizeof epoch, mac);
    burn(unit, sizeof unit);
    if (!done)
        return;
    sd.epoch = epoch;
    memcpy(sd.tag, mac, sizeof sd.tag);
    adv_set_service_data((const uint8_t *)&sd, sizeof sd);
}

void bad_lock_on_name(const gatts_write_t *w)
{
    if (w->offset != 0 || w->len > ATT_MTU - 3)
        return;
    memcpy(m_door.name, w->data, w->len); // expect: tainted-length
    m_door.name_len = (uint8_t)w->len;
}

void ok_lock_on_name(const gatts_write_t *w)
{
    uint16_t n = MIN(w->len, DOOR_NAME_LEN);

    if (w->offset != 0)
        return;
    memcpy(m_door.name, w->data, n);
    m_door.name[n] = '\0';
    m_door.name_len = (uint8_t)n;
}
