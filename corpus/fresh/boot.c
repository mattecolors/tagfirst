#include "../dev/fw.h"

#define SLOT 0x10010000
#define VER_ADDR 0x1000C000

struct pkg {
    uint32_t version;
    uint8_t  code[8192];
    uint8_t  sig[64];
};
static struct pkg p;

static int fetch(void) { return uart_read_bytes(0, (uint8_t *)&p, sizeof(p), 5000) == sizeof(p) ? 0 : -1; }

static int genuine(ed25519_key *pub) {
    int yes = 0;
    int rc = wc_ed25519_verify_msg(p.sig, 64, (const byte *)&p, offsetof(struct pkg, sig), &yes, pub);
    return rc == 0 && yes == 1;
}

static int newer(void) {
    uint32_t have;
    flash_simple_read(VER_ADDR, &have, 4);
    return p.version > have;
}

int bad_no_signature(void) {
    if (fetch() || !newer())
        return -1;
    flash_simple_write(SLOT, p.code, sizeof(p.code)); // expect: unverified-image
    return 0;
}

int bad_no_version(ed25519_key *pub) {
    if (fetch() || !genuine(pub))
        return -1;
    flash_simple_write(SLOT, p.code, sizeof(p.code)); // expect: rollback
    return 0;
}

int bad_only_rc(ed25519_key *pub) {
    int yes = 0;
    if (fetch() || !newer())
        return -1;
    if (wc_ed25519_verify_msg(p.sig, 64, (const byte *)&p, offsetof(struct pkg, sig), &yes, pub) != 0) // expect: verify-ignored
        return -1;
    flash_simple_write(SLOT, p.code, sizeof(p.code));
    return 0;
}

int bad_write_first(ed25519_key *pub) {
    if (fetch() || !newer())
        return -1;
    flash_simple_write(SLOT, p.code, sizeof(p.code)); // expect: verify-after-use
    if (!genuine(pub))
        return -1;
    return 0;
}

int bad_refetched(ed25519_key *pub) {
    if (fetch() || !genuine(pub) || !newer())
        return -1;
    uart_read_bytes(0, p.code, sizeof(p.code), 5000);
    flash_simple_write(SLOT, p.code, sizeof(p.code)); // expect: unverified-image
    return 0;
}

int ok_all_checks(ed25519_key *pub) {
    if (fetch() || !genuine(pub) || !newer())
        return -1;
    flash_simple_write(SLOT, p.code, sizeof(p.code));
    return 0;
}

int ok_goto_style(ed25519_key *pub) {
    int rc = -1;
    if (fetch())
        goto out;
    if (!newer())
        goto out;
    if (!genuine(pub))
        goto out;
    flash_simple_write(SLOT, p.code, sizeof(p.code));
    rc = 0;
out:
    return rc;
}
