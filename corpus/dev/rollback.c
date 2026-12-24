#include "fw.h"

#define APP_ADDR 0x10010000
#define VERSION_ADDR 0x1000E000

typedef struct {
    uint32_t version;
    uint32_t size;
    uint8_t body[2048];
} image_t;

static image_t img;
static uint8_t sig[64];

static int receive(ed25519_key *key) {
    int ok = 0;
    uart_read_bytes(0, sig, sizeof(sig), 100);
    uart_read_bytes(0, (uint8_t *)&img, sizeof(img), 100);
    if (wc_ed25519_verify_msg(sig, 64, (uint8_t *)&img, sizeof(img), &ok, key) != 0)
        return -1;
    return ok == 1 ? 0 : -1;
}

int bad_never_compared(ed25519_key *key) {
    if (receive(key) != 0)
        return -1;
    flash_simple_write(APP_ADDR, img.body, sizeof(img.body)); // expect: rollback
    return 0;
}

int bad_zero_skips_check(ed25519_key *key) {
    uint32_t installed;
    if (receive(key) != 0)
        return -1;
    flash_simple_read(VERSION_ADDR, &installed, 4);
    if (img.version != 0 && img.version < installed)
        return -1;
    flash_simple_write(APP_ADDR, img.body, sizeof(img.body)); // expect: rollback
    return 0;
}

int bad_only_inequality(ed25519_key *key) {
    uint32_t installed;
    if (receive(key) != 0)
        return -1;
    flash_simple_read(VERSION_ADDR, &installed, 4);
    if (img.version == installed)
        return 0;
    flash_simple_write(APP_ADDR, img.body, sizeof(img.body)); // expect: rollback
    return 0;
}

int bad_version_not_signed(ed25519_key *key) {
    uint32_t version, installed;
    int ok = 0;
    uart_read_bytes(0, (uint8_t *)&version, 4, 100);
    uart_read_bytes(0, sig, sizeof(sig), 100);
    uart_read_bytes(0, img.body, sizeof(img.body), 100);
    if (wc_ed25519_verify_msg(sig, 64, img.body, sizeof(img.body), &ok, key) != 0 || !ok)
        return -1;
    flash_simple_read(VERSION_ADDR, &installed, 4);
    if (version < installed)
        return -1;
    flash_simple_write(APP_ADDR, img.body, sizeof(img.body)); // expect: rollback
    return 0;
}

int ok_compared(ed25519_key *key) {
    uint32_t installed;
    if (receive(key) != 0)
        return -1;
    flash_simple_read(VERSION_ADDR, &installed, 4);
    if (img.version < installed)
        return -1;
    flash_simple_write(APP_ADDR, img.body, sizeof(img.body));
    return 0;
}

static bool newer(uint32_t version) {
    uint32_t installed;
    flash_simple_read(VERSION_ADDR, &installed, 4);
    return version > installed;
}

int ok_compared_in_helper(ed25519_key *key) {
    if (receive(key) != 0)
        return -1;
    if (!newer(img.version))
        return -1;
    flash_simple_write(APP_ADDR, img.body, sizeof(img.body));
    return 0;
}
