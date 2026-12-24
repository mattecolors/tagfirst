#include "../dev/fw.h"

#define KEY_ADDR 0x1000E000

int bad_mac_memcmp(Hmac *h, const uint8_t *msg, const uint8_t *given) {
    uint8_t want[32];
    wc_HmacUpdate(h, msg, 64);
    wc_HmacFinal(h, want);
    if (memcmp(given, want, 32)) // expect: timing-compare
        return -1;
    return 0;
}

int bad_early_exit(Hmac *h, const uint8_t *msg, const uint8_t *given) {
    uint8_t want[32];
    wc_HmacUpdate(h, msg, 64);
    wc_HmacFinal(h, want);
    for (int i = 0; i < 32; i++)
        if (given[i] != want[i]) // expect: timing-compare
            return -1;
    return 0;
}

void bad_nonce_rand(uint8_t *nonce) {
    srand(HAL_GetTick());
    for (int i = 0; i < 16; i++)
        nonce[i] = rand() & 0xff; // expect: weak-rng
}

void bad_debug_key(void) {
    uint8_t master_key[16];
    flash_simple_read(KEY_ADDR, master_key, 16);
    for (int i = 0; i < 16; i++)
        printf("%02x", master_key[i]); // expect: secret-logged
    mbedtls_platform_zeroize(master_key, sizeof(master_key));
}

int bad_left_on_stack(mbedtls_aes_context *c) {
    uint8_t device_key[32]; // expect: secret-not-wiped
    flash_simple_read(KEY_ADDR, device_key, 32);
    return mbedtls_aes_setkey_enc(c, device_key, 256);
}

int ok_constant_time(Hmac *h, const uint8_t *msg, const uint8_t *given) {
    uint8_t want[32];
    uint8_t diff = 0;
    wc_HmacUpdate(h, msg, 64);
    wc_HmacFinal(h, want);
    for (int i = 0; i < 32; i++)
        diff |= given[i] ^ want[i];
    return diff ? -1 : 0;
}

int ok_blink_jitter(void) {
    return 100 + rand() % 50;
}

int ok_compare_magic(const uint8_t *hdr) {
    return memcmp(hdr, "DRON", 4) == 0;
}
