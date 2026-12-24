#include "fw.h"

#define APP_ADDR 0x10010000
#define STAGING_ADDR 0x10040000
#define PAGE 1024

static uint8_t page[PAGE];

void bad_no_check_at_all(void) {
    for (int i = 0; i < 64; i++) {
        uart_read_bytes(0, page, PAGE, 100);
        flash_simple_write(APP_ADDR + i * PAGE, page, PAGE); // expect: unverified-image
    }
}

void bad_crc_is_not_a_signature(void) {
    uint32_t crc;
    uart_read_bytes(0, page, PAGE, 100);
    uart_read_bytes(0, (uint8_t *)&crc, 4, 100);
    if (crc32(page, PAGE) != crc)
        return;
    flash_simple_write(APP_ADDR, page, PAGE); // expect: unverified-image
}

void bad_hash_came_with_image(void) {
    uint8_t want[32], got[32];
    uart_read_bytes(0, want, 32, 100);
    uart_read_bytes(0, page, PAGE, 100);
    wc_Sha256Hash(page, PAGE, got);
    if (memcmp(want, got, 32) != 0)
        return;
    flash_simple_write(APP_ADDR, page, PAGE); // expect: unverified-image
}

int bad_failure_falls_through(ed25519_key *key) {
    uint8_t sig[64];
    int ok = 0;
    uart_read_bytes(0, sig, 64, 100);
    uart_read_bytes(0, page, PAGE, 100);
    int ret = wc_ed25519_verify_msg(sig, 64, page, PAGE, &ok, key);
    if (ret != 0 || ok != 1)
        printf("signature check failed\n");
    flash_simple_write(APP_ADDR, page, PAGE); // expect: unverified-image
    return 0;
}

void bad_boots_staging(void) {
    void (*entry)(void) = (void (*)(void))(*(uint32_t *)(STAGING_ADDR + 4));
    entry(); // expect: unverified-image
}

int bad_debug_bypass(ed25519_key *key) {
    uint8_t sig[64], flags;
    int ok = 0;
    uart_read_bytes(0, &flags, 1, 100);
    uart_read_bytes(0, sig, 64, 100);
    uart_read_bytes(0, page, PAGE, 100);
    if (!(flags & 0x80)) {
        if (wc_ed25519_verify_msg(sig, 64, page, PAGE, &ok, key) != 0 || !ok)
            return -1;
    }
    flash_simple_write(APP_ADDR, page, PAGE); // expect: unverified-image
    return 0;
}

int ok_verified_first(ed25519_key *key, uint32_t installed) {
    struct { uint32_t version; uint8_t body[PAGE]; } pkg;
    uint8_t sig[64];
    int ok = 0;
    uart_read_bytes(0, sig, 64, 100);
    uart_read_bytes(0, (uint8_t *)&pkg, sizeof(pkg), 100);
    if (wc_ed25519_verify_msg(sig, 64, (uint8_t *)&pkg, sizeof(pkg), &ok, key) != 0 || ok != 1)
        return -1;
    if (pkg.version <= installed)
        return -1;
    flash_simple_write(APP_ADDR, pkg.body, PAGE);
    return 0;
}

int ok_status_variable(ed25519_key *key, uint32_t installed) {
    struct { uint32_t version; uint8_t body[PAGE]; } pkg;
    uint8_t sig[64];
    int ok = 0, result = -1;
    uart_read_bytes(0, sig, 64, 100);
    uart_read_bytes(0, (uint8_t *)&pkg, sizeof(pkg), 100);
    if (wc_ed25519_verify_msg(sig, 64, (uint8_t *)&pkg, sizeof(pkg), &ok, key) != 0)
        goto out;
    if (ok != 1)
        goto out;
    if (pkg.version <= installed)
        goto out;
    result = 0;
out:
    if (result == 0)
        flash_simple_write(APP_ADDR, pkg.body, PAGE);
    return result;
}

void ok_boots_own_flash(void) {
    void (*entry)(void) = (void (*)(void))(*(uint32_t *)(APP_ADDR + 4));
    entry();
}

void ok_staging_only(void) {
    uart_read_bytes(0, page, PAGE, 100);
    flash_simple_write(STAGING_ADDR, page, PAGE);
}
