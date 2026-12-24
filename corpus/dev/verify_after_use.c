#include "fw.h"

#define APP_ADDR 0x10010000
#define APP_END 0x10020000
#define STAGING_ADDR 0x10040000

static uint8_t image[4096];

int bad_flash_then_verify(const uint8_t *pub) {
    uint8_t sig[64], digest[32];
    uart_read_bytes(0, sig, 64, 100);
    uart_read_bytes(0, image, sizeof(image), 100);
    flash_simple_write(APP_ADDR, image, sizeof(image)); // expect: verify-after-use
    wc_Sha256Hash(image, sizeof(image), digest);
    if (!uECC_verify(pub, digest, 32, sig, uECC_secp256r1()))
        return -1;
    return 0;
}

int bad_streaming(const uint8_t *pub) {
    uint8_t sig[64], digest[32], chunk[256];
    wc_Sha256 sha;
    wc_InitSha256(&sha);
    uart_read_bytes(0, sig, 64, 100);
    for (uint32_t off = 0; off < 0x8000; off += sizeof(chunk)) {
        uart_read_bytes(0, chunk, sizeof(chunk), 100);
        wc_Sha256Update(&sha, chunk, sizeof(chunk));
        flash_simple_write(APP_ADDR + off, chunk, sizeof(chunk)); // expect: verify-after-use
    }
    wc_Sha256Final(&sha, digest);
    if (!uECC_verify(pub, digest, 32, sig, uECC_secp256r1())) {
        flash_simple_erase(APP_ADDR);
        return -1;
    }
    return 0;
}

int ok_staging_then_verify(const uint8_t *pub, uint32_t installed) {
    uint8_t sig[64], digest[32], chunk[256];
    uint32_t version;
    wc_Sha256 sha;
    wc_InitSha256(&sha);
    uart_read_bytes(0, sig, 64, 100);
    for (uint32_t off = 0; off < 0x8000; off += sizeof(chunk)) {
        uart_read_bytes(0, chunk, sizeof(chunk), 100);
        flash_simple_write(STAGING_ADDR + off, chunk, sizeof(chunk));
    }
    for (uint32_t off = 0; off < 0x8000; off += sizeof(chunk)) {
        flash_simple_read(STAGING_ADDR + off, chunk, sizeof(chunk));
        wc_Sha256Update(&sha, chunk, sizeof(chunk));
    }
    wc_Sha256Final(&sha, digest);
    if (!uECC_verify(pub, digest, 32, sig, uECC_secp256r1()))
        return -1;
    flash_simple_read(STAGING_ADDR, &version, 4);
    if (version < installed)
        return -1;
    for (uint32_t off = 0; off < 0x8000; off += sizeof(chunk)) {
        flash_simple_read(STAGING_ADDR + off, chunk, sizeof(chunk));
        flash_simple_write(APP_ADDR + off, chunk, sizeof(chunk));
    }
    return 0;
}
