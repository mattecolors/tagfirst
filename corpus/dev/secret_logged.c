#include "fw.h"

static uint8_t session_key[32];

void bad_hexdump(void) {
    print_hex(session_key, sizeof(session_key)); // expect: secret-logged
}

void bad_printf_pin(const char *pin) {
    printf("wrong pin: %s\n", pin); // expect: secret-logged
}

void bad_derived(const uint8_t *master) {
    uint8_t k[32];
    wc_HKDF(WC_SHA256, master, 32, NULL, 0, NULL, 0, k, sizeof(k));
    hexdump("derived", k, sizeof(k)); // expect: secret-logged
    wc_ForceZero(k, sizeof(k));
}

void ok_key_metadata(int key_index, size_t key_len) {
    printf("using key slot %d, %u bytes\n", key_index, (unsigned)key_len);
}

void ok_public_key(const uint8_t *public_key) {
    print_hex(public_key, 32);
}

void ok_after_wipe(void) {
    uint8_t secret[16];
    MXC_TRNG_Random(secret, sizeof(secret));
    use(secret);
    wc_ForceZero(secret, sizeof(secret));
    printf("done\n");
}
