#include "fw.h"

#define EXT_IMAGE 0x90000000
#define APP_ADDR 0x10010000

static uint8_t image[4096];

int bad_read_twice(const uint8_t *pub) {
    uint8_t sig[64], digest[32];
    spi_flash_read(EXT_IMAGE, sig, 64);
    spi_flash_read(EXT_IMAGE + 64, image, sizeof(image));
    wc_Sha256Hash(image, sizeof(image), digest);
    if (!uECC_verify(pub, digest, 32, sig, uECC_secp256r1()))
        return -1;
    spi_flash_read(EXT_IMAGE + 64, image, sizeof(image));
    flash_simple_write(APP_ADDR, image, sizeof(image)); // expect: verify-toctou
    return 0;
}

int bad_mapped(const uint8_t *sig, const uint8_t *pub) {
    uint8_t digest[32];
    wc_Sha256Hash((const uint8_t *)EXT_IMAGE, 4096, digest);
    if (!uECC_verify(pub, digest, 32, sig, uECC_secp256r1()))
        return -1;
    memcpy(image, (const uint8_t *)EXT_IMAGE, 4096);
    ((void (*)(void))image)(); // expect: verify-toctou
    return 0;
}

int ok_single_copy(const uint8_t *pub, uint32_t installed) {
    uint8_t sig[64], digest[32];
    spi_flash_read(EXT_IMAGE, sig, 64);
    spi_flash_read(EXT_IMAGE + 64, image, sizeof(image));
    wc_Sha256Hash(image, sizeof(image), digest);
    if (!uECC_verify(pub, digest, 32, sig, uECC_secp256r1()))
        return -1;
    uint32_t version = image[0];
    if (version < installed)
        return -1;
    flash_simple_write(APP_ADDR, image, sizeof(image));
    return 0;
}
