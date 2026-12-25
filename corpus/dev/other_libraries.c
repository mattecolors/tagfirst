#include "fw.h"

/* The same mistakes through libraries with other calling conventions. */

void bad_bearssl_tag_dropped(br_gcm_context *gc, const uint8_t *iv, uint8_t *img, const uint8_t *tag) {
    uart_read_bytes(0, img, 1024, 100);
    br_gcm_reset(gc, iv, 12);
    br_gcm_run(gc, 0, img, 1024);
    br_gcm_check_tag(gc, tag); // expect: verify-ignored
}

int ok_bearssl(br_gcm_context *gc, const uint8_t *iv, uint8_t *img, const uint8_t *tag) {
    uart_read_bytes(0, img, 1024, 100);
    br_gcm_reset(gc, iv, 12);
    br_gcm_run(gc, 0, img, 1024);
    if (!br_gcm_check_tag(gc, tag))
        return -1;
    return 0;
}

void bad_secretbox_fixed_nonce(uint8_t *out, const uint8_t *msg, const uint8_t *key) {
    static const uint8_t nonce[24] = {0};
    crypto_secretbox_easy(out, msg, 64, nonce, key); // expect: nonce-reuse
}

void ok_secretbox(uint8_t *out, const uint8_t *msg, const uint8_t *key) {
    uint8_t nonce[24];
    randombytes_buf(nonce, sizeof(nonce));
    crypto_secretbox_easy(out, msg, 64, nonce, key);
}

int bad_password_in_source(void) {
    char password[24];
    uart_read_bytes(0, password, sizeof(password), 100);
    return strcmp(password, "letmein") == 0; // expect: timing-compare
}

int ok_command_word(void) {
    char line[24];
    uart_read_bytes(0, line, sizeof(line), 100);
    return strncmp(line, "status", 6) == 0;
}
