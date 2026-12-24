#include "fw.h"

#define APP_ADDR 0x10010000

static uint8_t image[4096];

static void receive_image(uint8_t *sig) {
    uart_read_bytes(0, sig, 64, 100);
    uart_read_bytes(0, image, sizeof(image), 100);
}

void bad_discarded(const uint8_t *pub) {
    uint8_t sig[64], digest[32];
    receive_image(sig);
    wc_Sha256Hash(image, sizeof(image), digest);
    uECC_verify(pub, digest, 32, sig, uECC_secp256r1()); // expect: verify-ignored
    flash_simple_write(APP_ADDR, image, sizeof(image));
}

int bad_out_argument(ed25519_key *key) {
    uint8_t sig[64];
    int res = 0;
    receive_image(sig);
    int ret = wc_ed25519_verify_msg(sig, 64, image, sizeof(image), &res, key); // expect: verify-ignored
    if (ret != 0)
        return ret;
    flash_simple_write(APP_ADDR, image, sizeof(image));
    return 0;
}

static int check_image(const uint8_t *sig, const uint8_t *pub) {
    uint8_t digest[32];
    mbedtls_sha256(image, sizeof(image), digest, 0);
    if (!uECC_verify(pub, digest, 32, sig, uECC_secp256r1()))
        return -1;
    return 0;
}

void bad_wrapper_discarded(const uint8_t *pub) {
    uint8_t sig[64];
    receive_image(sig);
    check_image(sig, pub); // expect: verify-ignored
    flash_simple_write(APP_ADDR, image, sizeof(image));
}

void bad_assigned_never_read(const uint8_t *pub) {
    uint8_t sig[64];
    int status;
    receive_image(sig);
    status = check_image(sig, pub); // expect: verify-ignored
    flash_simple_write(APP_ADDR, image, sizeof(image));
}

int ok_checked_through_wrapper(const uint8_t *pub, uint32_t installed) {
    uint8_t sig[64];
    receive_image(sig);
    if (check_image(sig, pub))
        return -1;
    uint32_t version = *(uint32_t *)image;
    if (version < installed)
        return -1;
    flash_simple_write(APP_ADDR, image, sizeof(image));
    return 0;
}

int ok_returned_to_caller(const uint8_t *sig, const uint8_t *pub) {
    uint8_t digest[32];
    mbedtls_sha256(image, sizeof(image), digest, 0);
    return uECC_verify(pub, digest, 32, sig, uECC_secp256r1());
}

int ok_accumulated(const uint8_t *sig, ed25519_key *key) {
    int res = 0, ret = 0;
    ret |= wc_ed25519_verify_msg(sig, 64, image, sizeof(image), &res, key);
    ret |= (res != 1);
    if (ret)
        return -1;
    return 0;
}
