/* Written after the tag rules-frozen. The analyzer changed after these were first run. */
#include "../dev/fw.h"

typedef enum { MSG_OK = 0, MSG_BAD_TAG = 3, MSG_SHORT = 4 } msg_status_t;

typedef struct {
    uint8_t key[32];
    uint8_t nonce[12];
    uint64_t sent;
} session_t;

typedef struct {
    uint8_t nonce[12];
    uint16_t len;
    uint8_t data[200];
    uint8_t tag[16];
} sealed_t;

static session_t session;
static uint8_t motor_limits[4];

void bad_session_nonce_never_advances(const uint8_t *a, const uint8_t *b, sealed_t *out) {
    MXC_TRNG_Random(session.nonce, sizeof(session.nonce));
    crypto_aead_lock(out->data, out->tag, session.key, session.nonce, NULL, 0, a, 100);
    session.sent++;
    crypto_aead_lock(out->data + 100, out->tag, session.key, session.nonce, NULL, 0, b, 100); // expect: nonce-reuse
}

void bad_string_nonce(psa_key_id_t id, const uint8_t *m, uint8_t *out, size_t *olen) {
    psa_aead_encrypt(id, PSA_ALG_GCM, "drone-nonce1", 12, NULL, 0, m, 64, out, 80, olen); // expect: nonce-reuse
}

void ok_nonce_from_sender(sealed_t *in, uint8_t *pt) {
    uart_read_bytes(0, (uint8_t *)in, sizeof(*in), 100);
    if (crypto_aead_unlock(pt, in->tag, session.key, in->nonce, NULL, 0, in->data, sizeof(in->data)) != 0)
        return;
    memcpy(motor_limits, pt, sizeof(motor_limits));
}

static msg_status_t open_message(sealed_t *in, uint8_t *pt) {
    if (in->len > sizeof(in->data))
        return MSG_SHORT;
    if (crypto_aead_unlock(pt, in->tag, session.key, in->nonce, NULL, 0, in->data, in->len))
        return MSG_BAD_TAG;
    return MSG_OK;
}

void bad_status_not_looked_at(void) {
    sealed_t in;
    uint8_t pt[200];
    uart_read_bytes(0, (uint8_t *)&in, sizeof(in), 100);
    open_message(&in, pt); // expect: verify-ignored
    memcpy(motor_limits, pt, sizeof(motor_limits));
}

void bad_only_one_error_handled(void) {
    sealed_t in;
    uint8_t pt[200];
    uart_read_bytes(0, (uint8_t *)&in, sizeof(in), 100);
    if (open_message(&in, pt) == MSG_SHORT)
        return;
    flash_simple_write(0x1007A000, pt, 64); // expect: unauth-crypto
}

void ok_status_switch(void) {
    sealed_t in;
    uint8_t pt[200];
    uart_read_bytes(0, (uint8_t *)&in, sizeof(in), 100);
    switch (open_message(&in, pt)) {
    case MSG_OK:
        flash_simple_write(0x1007A000, pt, 64);
        break;
    default:
        break;
    }
}

void ok_status_ternary(void) {
    sealed_t in;
    uint8_t pt[200];
    uart_read_bytes(0, (uint8_t *)&in, sizeof(in), 100);
    bool good = open_message(&in, pt) == MSG_OK ? true : false;
    if (good)
        flash_simple_write(0x1007A000, pt, 64);
}
