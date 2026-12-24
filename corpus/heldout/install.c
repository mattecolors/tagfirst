/* Written after the tag rules-frozen. The analyzer changed after these were first run. */
#include "../dev/fw.h"

#define SLOT_A_ADDR 0x10010000
#define SLOT_B_ADDR 0x10030000
#define IMAGE_SIZE 0x4000
#define VERSION_PAGE 0x1000C000

struct manifest {
    uint32_t fw_version;
    uint8_t digest[32];
    uint8_t signature[64];
};

static uint8_t work[IMAGE_SIZE];

static bool manifest_is_genuine(const struct manifest *m, mbedtls_pk_context *pk) {
    uint8_t h[32];
    mbedtls_sha256((const uint8_t *)m, offsetof(struct manifest, signature), h, 0);
    return mbedtls_pk_verify(pk, MBEDTLS_MD_SHA256, h, sizeof(h), m->signature, 64) == 0;
}

int bad_manifest_signed_but_image_not(mbedtls_pk_context *pk) {
    struct manifest m;
    uint32_t have;
    uart_read_bytes(0, (uint8_t *)&m, sizeof(m), 100);
    uart_read_bytes(0, work, sizeof(work), 100);
    if (!manifest_is_genuine(&m, pk))
        return -1;
    flash_simple_read(VERSION_PAGE, &have, 4);
    if (m.fw_version <= have)
        return -1;
    flash_simple_write(SLOT_A_ADDR, work, sizeof(work)); // expect: unverified-image
    return 0;
}

int ok_manifest_then_digest(mbedtls_pk_context *pk) {
    struct manifest m;
    uint8_t h[32];
    uint32_t have;
    uart_read_bytes(0, (uint8_t *)&m, sizeof(m), 100);
    uart_read_bytes(0, work, sizeof(work), 100);
    if (!manifest_is_genuine(&m, pk))
        return -1;
    mbedtls_sha256(work, sizeof(work), h, 0);
    if (memcmp(h, m.digest, sizeof(h)) != 0)
        return -1;
    flash_simple_read(VERSION_PAGE, &have, 4);
    if (m.fw_version <= have)
        return -1;
    flash_simple_write(SLOT_A_ADDR, work, sizeof(work));
    return 0;
}

int bad_version_check_wrong_way_round(mbedtls_pk_context *pk) {
    struct manifest m;
    uint8_t h[32];
    uint32_t have;
    uart_read_bytes(0, (uint8_t *)&m, sizeof(m), 100);
    uart_read_bytes(0, work, sizeof(work), 100);
    if (!manifest_is_genuine(&m, pk))
        return -1;
    mbedtls_sha256(work, sizeof(work), h, 0);
    if (memcmp(h, m.digest, sizeof(h)) != 0)
        return -1;
    flash_simple_read(VERSION_PAGE, &have, 4);
    if (m.fw_version > have)
        return -1;
    flash_simple_write(SLOT_A_ADDR, work, sizeof(work)); // expect: rollback
    return 0;
}

int bad_erase_after_failure_is_too_late(const uint8_t *pub, const uint8_t *sig) {
    uint8_t h[32], buf[512];
    wc_Sha256 sha;
    int remaining = IMAGE_SIZE;
    uint32_t addr = SLOT_B_ADDR;
    wc_InitSha256(&sha);
    do {
        MXC_UART_ReadRXFIFO(MXC_UART0, buf, sizeof(buf));
        MXC_FLC_Write(addr, sizeof(buf), (uint32_t *)buf); // expect: verify-after-use
        wc_Sha256Update(&sha, buf, sizeof(buf));
        addr += sizeof(buf);
        remaining -= sizeof(buf);
    } while (remaining > 0);
    wc_Sha256Final(&sha, h);
    if (crypto_eddsa_check(sig, pub, h, sizeof(h)) != 0) {
        MXC_FLC_PageErase(SLOT_B_ADDR);
        return -1;
    }
    return 0;
}

typedef void (*entry_t)(void);

void bad_boot_from_sd(void) {
    static uint8_t ram[2048];
    sdcard_read_block(0, ram, sizeof(ram));
    entry_t go = (entry_t)ram;
    go(); // expect: unverified-image
}

int bad_header_reread(const uint8_t *pub) {
    uint8_t h[32], sig[64];
    spi_flash_read(0x0, sig, sizeof(sig));
    spi_flash_read(0x40, work, sizeof(work));
    wc_Sha256Hash(work, sizeof(work), h);
    if (crypto_eddsa_check(sig, pub, h, sizeof(h)))
        return -1;
    spi_flash_read(0x40, work, sizeof(work));
    flash_simple_write(SLOT_A_ADDR, work, sizeof(work)); // expect: verify-toctou
    return 0;
}
