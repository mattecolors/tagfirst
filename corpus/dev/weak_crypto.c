#include "fw.h"

void bad_ecb(Aes *aes, const uint8_t *in, uint8_t *out) {
    wc_AesEcbEncrypt(aes, out, in, 1024); // expect: weak-crypto
}

void ok_one_block(mbedtls_aes_context *aes, const uint8_t *in, uint8_t *out) {
    mbedtls_aes_crypt_ecb(aes, 1, in, out);
}

int bad_short_tag(mbedtls_gcm_context *gcm, const uint8_t *iv, uint8_t *in, uint8_t *out) {
    uint8_t tag[4];
    uart_read_bytes(0, in, 64, 100);
    uart_read_bytes(0, tag, 4, 100);
    return mbedtls_gcm_auth_decrypt(gcm, 64, iv, 12, 0, 0, tag, 4, in, out); // expect: weak-crypto
}

int ok_full_tag(mbedtls_gcm_context *gcm, const uint8_t *iv, uint8_t *in, uint8_t *out) {
    uint8_t tag[16];
    uart_read_bytes(0, in, 64, 100);
    uart_read_bytes(0, tag, 16, 100);
    return mbedtls_gcm_auth_decrypt(gcm, 64, iv, 12, 0, 0, tag, 16, in, out);
}

void ok_checksum_of_own_data(const uint8_t *table, uint8_t *out) {
    mbedtls_sha256(table, 128, out, 0);
}
