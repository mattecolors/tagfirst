#include "fw.h"

static char unlock_pin[7];

int bad_mac_memcmp(Hmac *h, const uint8_t *msg, const uint8_t *received) {
    uint8_t calc[32];
    wc_HmacUpdate(h, msg, 64);
    wc_HmacFinal(h, calc);
    if (memcmp(calc, received, 32) != 0) // expect: timing-compare
        return -1;
    return 0;
}

int bad_pin_strcmp(const char *entered) {
    return strcmp(entered, unlock_pin) == 0; // expect: timing-compare
}

static int same(const uint8_t *a, const uint8_t *b, int n) {
    for (int i = 0; i < n; i++) {
        if (a[i] != b[i]) // expect: timing-compare
            return 0;
    }
    return 1;
}

int bad_hand_written(mbedtls_md_context_t *md, const uint8_t *msg, const uint8_t *received) {
    uint8_t calc[32];
    mbedtls_md_hmac_update(md, msg, 64);
    mbedtls_md_hmac_finish(md, calc);
    return same(calc, received, 32) ? 0 : -1;
}

int ok_constant_time(Hmac *h, const uint8_t *msg, const uint8_t *received) {
    uint8_t calc[32];
    wc_HmacUpdate(h, msg, 64);
    wc_HmacFinal(h, calc);
    return ConstantCompare(calc, received, 32) == 0 ? 0 : -1;
}

int ok_public_digest(const uint8_t *image, const uint8_t *manifest_digest) {
    uint8_t digest[32];
    wc_Sha256Hash(image, 4096, digest);
    return memcmp(digest, manifest_digest, 32) == 0;
}

int ok_config_key(const char *key, const char *value) {
    if (strcmp(key, "baud") == 0)
        return atoi(value);
    return -1;
}

int ok_gpio(uint32_t pin_state, uint32_t last_pin_state) {
    return memcmp(&pin_state, &last_pin_state, 4);
}

int ok_xor_loop(Hmac *h, const uint8_t *msg, const uint8_t *received) {
    uint8_t calc[32], diff = 0;
    wc_HmacUpdate(h, msg, 64);
    wc_HmacFinal(h, calc);
    for (int i = 0; i < 32; i++)
        diff |= calc[i] ^ received[i];
    return diff == 0 ? 0 : -1;
}
