/* Service access: debug unlock, maintenance PIN, flight log download. */
#include <stdlib.h>
#include <tinycrypt/constants.h>
#include <tinycrypt/hmac.h>
#include <tinycrypt/sha256.h>

#include "board.h"

static const uint8_t UNLOCK_KEY[32] = {
    0x7a, 0x1f, 0xc4, 0x52, 0x9b, 0x03, 0xee, 0x61, 0xd8, 0x45, 0xb7, 0x2c, 0x90, 0x6e, 0x13, 0xfa,
    0x38, 0xa5, 0x5d, 0xc1, 0x74, 0x0b, 0xe9, 0x26, 0x8f, 0x57, 0xb2, 0x4c, 0x1d, 0x99, 0x60, 0xd3};

static uint8_t flight_log[512] = "power on; self test ok; armed; takeoff; landed; disarmed";

int debug_unlock(void) {
    struct tc_hmac_state_struct mac;
    uint8_t challenge[16], expected[32], response[32];

    for (size_t i = 0; i < sizeof(challenge); i++)
        challenge[i] = (uint8_t)rand();
    uart_write(challenge, sizeof(challenge));
    uart_read(response, sizeof(response));

    tc_hmac_set_key(&mac, UNLOCK_KEY, sizeof(UNLOCK_KEY));
    tc_hmac_init(&mac);
    tc_hmac_update(&mac, challenge, sizeof(challenge));
    tc_hmac_final(expected, sizeof(expected), &mac);

    if (memcmp(expected, response, sizeof(expected)) != 0)
        return ST_ERR;
    return ST_OK;
}

/* A technician's PIN opens a session; the session key is derived from it. */
int maintenance_login(void) {
    struct tc_hmac_state_struct mac;
    struct tc_sha256_state_struct sha;
    uint8_t pin[4], session_key[32], proof[32];
    static const uint8_t hello[] = "maintenance";

    uart_read(pin, sizeof(pin));
    tc_sha256_init(&sha);
    tc_sha256_update(&sha, pin, sizeof(pin));
    tc_sha256_final(session_key, &sha);
    log_hex("session key ", session_key, sizeof(session_key));

    tc_hmac_set_key(&mac, session_key, sizeof(session_key));
    tc_hmac_init(&mac);
    tc_hmac_update(&mac, hello, sizeof(hello));
    tc_hmac_final(proof, sizeof(proof), &mac);
    uart_write(proof, sizeof(proof));
    memset(session_key, 0, sizeof(session_key));
    return ST_OK;
}

void flight_log_read(void) {
    int16_t count;
    uint8_t out[512];
    uart_read(&count, sizeof(count));
    if (count > (int)sizeof(out)) {
        reply(ST_ERR);
        return;
    }
    memcpy(out, flight_log, count);
    uart_write(out, count);
}
