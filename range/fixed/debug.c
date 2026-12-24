/* Service access: debug unlock, maintenance PIN, flight log download. */
#include <tinycrypt/constants.h>
#include <tinycrypt/hmac.h>
#include <tinycrypt/utils.h>

#include "board.h"

#define PIN_ROUNDS 20000

static uint8_t flight_log[512] = "power on; self test ok; armed; takeoff; landed; disarmed";

int debug_unlock(void) {
    struct tc_hmac_state_struct mac;
    uint8_t challenge[16], expected[32], response[32];

    trng_read(challenge, sizeof(challenge));
    uart_write(challenge, sizeof(challenge));
    uart_read(response, sizeof(response));

    tc_hmac_set_key(&mac, keys.unlock_key, sizeof(keys.unlock_key));
    tc_hmac_init(&mac);
    tc_hmac_update(&mac, challenge, sizeof(challenge));
    tc_hmac_final(expected, sizeof(expected), &mac);

    if (_compare(expected, response, sizeof(expected)) != 0)
        return ST_ERR;
    return ST_OK;
}

/* PBKDF2-HMAC-SHA256 for a single 32-byte block (RFC 8018, section 5.2). */
static void pbkdf2_sha256(uint8_t out[32], const uint8_t *pin, size_t pin_len, const uint8_t salt[16],
                          uint32_t rounds) {
    static const uint8_t block_one[4] = {0, 0, 0, 1};
    struct tc_hmac_state_struct mac;
    uint8_t u[32];

    tc_hmac_set_key(&mac, pin, pin_len);
    tc_hmac_init(&mac);
    tc_hmac_update(&mac, salt, 16);
    tc_hmac_update(&mac, block_one, sizeof(block_one));
    tc_hmac_final(u, sizeof(u), &mac);
    memcpy(out, u, sizeof(u));
    for (uint32_t i = 1; i < rounds; i++) {
        tc_hmac_set_key(&mac, pin, pin_len);
        tc_hmac_init(&mac);
        tc_hmac_update(&mac, u, sizeof(u));
        tc_hmac_final(u, sizeof(u), &mac);
        for (int j = 0; j < 32; j++)
            out[j] ^= u[j];
    }
    secure_wipe(u, sizeof(u));
}

/* A technician's PIN opens a session; the session key is derived from it. */
int maintenance_login(void) {
    struct tc_hmac_state_struct mac;
    uint8_t pin[4], session_key[32], proof[32];
    static const uint8_t hello[] = "maintenance";

    uart_read(pin, sizeof(pin));
    pbkdf2_sha256(session_key, pin, sizeof(pin), keys.pin_salt, PIN_ROUNDS);

    tc_hmac_set_key(&mac, session_key, sizeof(session_key));
    tc_hmac_init(&mac);
    tc_hmac_update(&mac, hello, sizeof(hello));
    tc_hmac_final(proof, sizeof(proof), &mac);
    uart_write(proof, sizeof(proof));
    secure_wipe(session_key, sizeof(session_key));
    secure_wipe(&mac, sizeof(mac));
    return ST_OK;
}

void flight_log_read(void) {
    uint16_t count;
    uint8_t out[512];
    uart_read(&count, sizeof(count));
    if (count > sizeof(out)) {
        reply(ST_ERR);
        return;
    }
    memcpy(out, flight_log, count);
    uart_write(out, count);
}
