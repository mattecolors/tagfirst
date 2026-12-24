#include "../dev/fw.h"

#define KEYSLOT 0x1000E000

static const uint8_t zeros[12];
static uint32_t msg_no;

int bad_static_zero_iv(Aes *aes, uint8_t *out, const uint8_t *in, uint8_t *tag) {
    return wc_AesGcmEncrypt(aes, out, in, 48, zeros, sizeof(zeros), tag, 16, NULL, 0); // expect: nonce-reuse
}

int bad_ram_counter_iv(mbedtls_gcm_context *g, uint8_t *out, const uint8_t *in, uint8_t *tag) {
    uint8_t iv[12] = {0};
    msg_no++;
    memcpy(iv, &msg_no, sizeof(msg_no));
    return mbedtls_gcm_crypt_and_tag(g, 1, 48, iv, 12, NULL, 0, in, out, 16, tag); // expect: nonce-reuse
}

int bad_two_messages_one_nonce(Aes *aes, WC_RNG *rng, uint8_t *a, uint8_t *b, uint8_t *ta, uint8_t *tb) {
    uint8_t n[12];
    if (wc_RNG_GenerateBlock(rng, n, sizeof(n)) != 0)
        return -1;
    if (wc_AesGcmEncrypt(aes, a, a, 32, n, sizeof(n), ta, 16, NULL, 0) != 0)
        return -1;
    return wc_AesGcmEncrypt(aes, b, b, 32, n, sizeof(n), tb, 16, NULL, 0); // expect: nonce-reuse
}

int bad_key_from_serial(mbedtls_gcm_context *g) {
    uint8_t k[32];
    MXC_SYS_GetUSN(k, NULL);
    int rc = mbedtls_gcm_setkey(g, 2, k, 256); // expect: weak-kdf
    mbedtls_platform_zeroize(k, sizeof(k));
    return rc;
}

int bad_literal_key(mbedtls_aes_context *c) {
    const unsigned char kek[16] = {9, 1, 8, 2, 7, 3, 6, 4, 5, 5, 4, 6, 3, 7, 2, 8}; // expect: hardcoded-key
    return mbedtls_aes_setkey_enc(c, kek, 128);
}

int ok_fresh_nonce_each(Aes *aes, WC_RNG *rng, uint8_t *a, uint8_t *b, uint8_t *ta, uint8_t *tb) {
    uint8_t n[12];
    if (wc_RNG_GenerateBlock(rng, n, sizeof(n)) != 0)
        return -1;
    if (wc_AesGcmEncrypt(aes, a, a, 32, n, sizeof(n), ta, 16, NULL, 0) != 0)
        return -1;
    if (wc_RNG_GenerateBlock(rng, n, sizeof(n)) != 0)
        return -1;
    return wc_AesGcmEncrypt(aes, b, b, 32, n, sizeof(n), tb, 16, NULL, 0);
}

int ok_key_from_flash(mbedtls_gcm_context *g) {
    uint8_t k[32];
    flash_simple_read(KEYSLOT, k, sizeof(k));
    int rc = mbedtls_gcm_setkey(g, 2, k, 256);
    mbedtls_platform_zeroize(k, sizeof(k));
    return rc;
}
