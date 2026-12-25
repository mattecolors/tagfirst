#include "fw.h"

static uint8_t board_id[4];
static uint32_t sent;
static uint32_t boots;

void bad_nonce_from_fixed_parts(mbedtls_gcm_context *g, const uint8_t *in, uint8_t *out, uint8_t *tag) {
    uint8_t iv[12] = {0};
    memcpy(iv, board_id, 4);
    memcpy(iv + 4, "DATA", 4);
    mbedtls_gcm_crypt_and_tag(g, 1, 32, iv, 12, 0, 0, in, out, 16, tag); // expect: nonce-reuse
}

void load_boot_count(void) {
    uint32_t n = 0;
    nvs_get_u32(store, "boots", &n);
    boots = n + 1;
    nvs_set_u32(store, "boots", boots);
}

void ok_boot_count_beside_counter(mbedtls_gcm_context *g, const uint8_t *in, uint8_t *out, uint8_t *tag) {
    uint32_t iv[3] = {0};
    sent++;
    iv[0] = boots;
    iv[1] = sent;
    mbedtls_gcm_crypt_and_tag(g, 1, 32, (uint8_t *)iv, 12, 0, 0, in, out, 16, tag);
}

void bad_seed(br_hmac_drbg_context *rng, uint8_t *token) {
    uint32_t now = HAL_GetTick();
    br_hmac_drbg_init(rng, &br_sha256_vtable, &now, sizeof(now)); // expect: weak-rng
    br_hmac_drbg_generate(rng, token, 16);
}

void bad_blocks_one_by_one(mbedtls_aes_context *aes, const uint8_t *in, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i += 16)
        mbedtls_aes_crypt_ecb(aes, 1, in + i, out + i); // expect: weak-crypto
}

void ok_counter_blocks(mbedtls_aes_context *aes, uint8_t *ctr, uint8_t *data, size_t n) {
    uint8_t pad[16];
    for (size_t i = 0; i < n; i++) {
        if (i % 16 == 0) {
            mbedtls_aes_crypt_ecb(aes, 1, ctr, pad);
            ctr[15]++;
        }
        data[i] ^= pad[i % 16];
    }
}
