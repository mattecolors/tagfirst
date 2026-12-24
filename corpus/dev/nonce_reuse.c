#include "fw.h"

static const uint8_t FIXED_IV[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
static uint32_t boot_counter;
static uint32_t stored_counter;

void bad_constant_table(Aes *aes, const uint8_t *msg, uint8_t *out, uint8_t *tag) {
    wc_AesGcmEncrypt(aes, out, msg, 64, FIXED_IV, 12, tag, 16, NULL, 0); // expect: nonce-reuse
}

void bad_zeroed(Aes *aes, const uint8_t *msg, uint8_t *out, uint8_t *tag) {
    uint8_t iv[12];
    memset(iv, 0, sizeof(iv));
    wc_AesGcmEncrypt(aes, out, msg, 64, iv, sizeof(iv), tag, 16, NULL, 0); // expect: nonce-reuse
}

void bad_ram_counter(const uint8_t *key, const uint8_t *msg, uint8_t *out, uint8_t *tag) {
    uint8_t nonce[12] = {0};
    boot_counter++;
    memcpy(nonce, &boot_counter, sizeof(boot_counter));
    wc_ChaCha20Poly1305_Encrypt(key, nonce, NULL, 0, msg, 32, out, tag); // expect: nonce-reuse
}

void bad_same_nonce_twice(mbedtls_gcm_context *gcm, const uint8_t *a, const uint8_t *b, uint8_t *out, uint8_t *tag) {
    uint8_t iv[12];
    MXC_TRNG_Random(iv, 12);
    mbedtls_gcm_crypt_and_tag(gcm, 1, 32, iv, 12, NULL, 0, a, out, 16, tag);
    mbedtls_gcm_crypt_and_tag(gcm, 1, 32, iv, 12, NULL, 0, b, out + 32, 16, tag + 16); // expect: nonce-reuse
}

void bad_loop_outside(Aes *aes, uint8_t blocks[8][64], uint8_t *out, uint8_t *tag) {
    uint8_t iv[12];
    MXC_TRNG_Random(iv, sizeof(iv));
    for (int i = 0; i < 8; i++) {
        wc_AesGcmEncrypt(aes, out + 64 * i, blocks[i], 64, iv, 12, tag + 16 * i, 16, NULL, 0); // expect: nonce-reuse
    }
}

static void seal(Aes *aes, const uint8_t *iv, const uint8_t *msg, uint8_t *out, uint8_t *tag) {
    wc_AesGcmEncrypt(aes, out, msg, 64, iv, 12, tag, 16, NULL, 0); // expect: nonce-reuse
}

void bad_constant_through_helper(Aes *aes, const uint8_t *msg, uint8_t *out, uint8_t *tag) {
    uint8_t iv[12] = {0};
    seal(aes, iv, msg, out, tag);
}

void ok_random_each_time(Aes *aes, uint8_t blocks[8][64], uint8_t *out, uint8_t *tag) {
    uint8_t iv[12];
    for (int i = 0; i < 8; i++) {
        MXC_TRNG_Random(iv, sizeof(iv));
        wc_AesGcmEncrypt(aes, out + 64 * i, blocks[i], 64, iv, 12, tag + 16 * i, 16, NULL, 0);
    }
}

void ok_counter_from_flash(const uint8_t *key, const uint8_t *msg, uint8_t *out, uint8_t *tag) {
    uint8_t nonce[12] = {0};
    MXC_FLC_Read(0x1007E000, &stored_counter, sizeof(stored_counter));
    stored_counter++;
    MXC_FLC_Write(0x1007E000, sizeof(stored_counter), &stored_counter);
    memcpy(nonce, &stored_counter, sizeof(stored_counter));
    wc_ChaCha20Poly1305_Encrypt(key, nonce, NULL, 0, msg, 32, out, tag);
}

void ok_incremented_between(Aes *aes, const uint8_t *a, const uint8_t *b, uint8_t *out, uint8_t *tag) {
    uint8_t iv[12];
    MXC_TRNG_Random(iv, sizeof(iv));
    wc_AesGcmEncrypt(aes, out, a, 64, iv, 12, tag, 16, NULL, 0);
    iv[11]++;
    wc_AesGcmEncrypt(aes, out + 64, b, 64, iv, 12, tag + 16, 16, NULL, 0);
}

void ok_same_nonce_other_key(const uint8_t *key_a, const uint8_t *key_b, const uint8_t *m, uint8_t *out, uint8_t *tag) {
    uint8_t nonce[12];
    MXC_TRNG_Random(nonce, 12);
    wc_ChaCha20Poly1305_Encrypt(key_a, nonce, NULL, 0, m, 32, out, tag);
    wc_ChaCha20Poly1305_Encrypt(key_b, nonce, NULL, 0, m, 32, out + 32, tag + 16);
}

void ok_random_prefix_ram_counter(const uint8_t *key, const uint8_t *msg, uint8_t *out, uint8_t *tag) {
    uint8_t nonce[12];
    MXC_TRNG_Random(nonce, 8);
    boot_counter++;
    memcpy(nonce + 8, &boot_counter, 4);
    wc_ChaCha20Poly1305_Encrypt(key, nonce, NULL, 0, msg, 32, out, tag);
}
