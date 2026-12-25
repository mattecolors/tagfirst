#include "fw.h"

typedef struct {
    uint32_t version, size;
    uint8_t mac[16];
} image_info_t;

static int tag_differs(const uint8_t *a, const uint8_t *b, int n) {
    uint8_t d = 0;
    for (int i = 0; i < n; i++)
        d |= a[i] ^ b[i];
    return d != 0;
}

int bad_open_then_apply(mbedtls_aes_context *aes, uint8_t *ctr, uint8_t *pkt) {
    size_t off = 0;
    uint8_t stream[16], plain[64];
    mbedtls_aes_crypt_ctr(aes, 64, &off, ctr, stream, pkt, plain);
    return apply_settings(plain, 64); // expect: unauth-crypto
}

int ok_tag_compared_by_hand(Cmac *cm, mbedtls_aes_context *aes, uint8_t *ctr, uint8_t *pkt) {
    size_t off = 0;
    uint8_t stream[16], plain[64], want[16];
    word32 n = 16;
    wc_CmacUpdate(cm, pkt, 64);
    wc_CmacFinal(cm, want, &n);
    if (tag_differs(want, pkt + 64, 16))
        return -1;
    mbedtls_aes_crypt_ctr(aes, 64, &off, ctr, stream, pkt, plain);
    return apply_settings(plain, 64);
}

int bad_switch_to_older(const image_info_t *info) {
    uint8_t digest[32];
    mbedtls_sha256(slot_address, info->size, digest, 0);
    if (mbedtls_pk_verify(&vendor, MBEDTLS_MD_SHA256, digest, 32, info->mac, 16) != 0)
        return -1;
    boot_request_upgrade(0); // expect: rollback
    return 0;
}

int ok_switch_to_newer(const image_info_t *info) {
    uint8_t digest[32];
    mbedtls_sha256(slot_address, info->size, digest, 0);
    if (mbedtls_pk_verify(&vendor, MBEDTLS_MD_SHA256, digest, 32, info->mac, 16) != 0)
        return -1;
    if (info->version <= installed_version())
        return -1;
    boot_request_upgrade(0);
    return 0;
}

void ok_only_this_element(const uint8_t *req) {
    uint8_t out[8];
    if (req[1] > sizeof(out))
        return;
    memcpy(out, req + 2, req[1]);
}

void bad_other_element(const uint8_t *req) {
    uint8_t out[8];
    if (req[1] > sizeof(out))
        return;
    memcpy(out, req + 2, req[0]); // expect: tainted-length
}
