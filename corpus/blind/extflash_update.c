/* Application updater: image is staged in external flash by the radio stack. */
#include "fw.h"

#define APP_ORIGIN  0x08040000u
#define APP_MAXLEN  (48u * 1024u)
#define SIG_BYTES   64

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t length;
} image_header_t;

typedef struct {
    int (*read)(uint32_t off, void *dst, uint32_t n);
    int (*erase)(uint32_t addr, uint32_t n);
    int (*program)(uint32_t addr, const void *src, uint32_t n);
    uint32_t (*get_version)(void);
    int (*set_version)(uint32_t v);
} flash_ops_t;

static const uint8_t update_pk[32] = {
    0x1f,0x42,0x8a,0x9c,0x55,0xd3,0x07,0xbe,0x61,0x2a,0xf8,0x90,0x3d,0xc4,0x7e,0x12,
    0xab,0x39,0xe6,0x04,0x8f,0x71,0x2c,0xd9,0x53,0xb8,0x0e,0x97,0x46,0xfa,0x1d,0x65,
};

/* layout: signature | header | body */
static union {
    uint32_t align;
    uint8_t b[SIG_BYTES + sizeof(image_header_t) + APP_MAXLEN];
} ram;

#define HDR_PTR   ((const image_header_t *)(ram.b + SIG_BYTES))
#define BODY_PTR  (ram.b + SIG_BYTES + sizeof(image_header_t))

static int stage_load(const flash_ops_t *ops, uint32_t *total)
{
    image_header_t h;

    if (ops->read(SIG_BYTES, &h, sizeof h) != 0)
        return -1;
    if (h.length == 0 || h.length > APP_MAXLEN)
        return -1;
    *total = SIG_BYTES + sizeof h + h.length;
    return ops->read(0, ram.b, *total);
}

static int signature_ok(uint32_t total)
{
    return crypto_eddsa_check(ram.b, update_pk, ram.b + SIG_BYTES, total - SIG_BYTES) == 0;
}

int bad_update_run(const flash_ops_t *ops)
{
    enum { ST_LOAD, ST_WRITE, ST_CHECK, ST_DONE } st = ST_LOAD;
    uint32_t total = 0, len = 0, ver = 0;

    for (;;) {
        switch (st) {
        case ST_LOAD:
            if (stage_load(ops, &total) != 0)
                return -1;
            len = total - SIG_BYTES - sizeof(image_header_t);
            ver = HDR_PTR->version;
            if (ver <= ops->get_version())
                return -1;
            st = ST_WRITE;
            break;
        case ST_WRITE:
            if (ops->erase(APP_ORIGIN, APP_MAXLEN) != 0 ||
                ops->program(APP_ORIGIN, BODY_PTR, len) != 0) // expect: verify-after-use
                return -1;
            st = ST_CHECK;
            break;
        case ST_CHECK:
            if (!signature_ok(total))
                return -1;
            st = ST_DONE;
            break;
        case ST_DONE:
            return ops->set_version(ver);
        }
    }
}

int bad_update_chunked(const flash_ops_t *ops)
{
    uint32_t total;

    if (stage_load(ops, &total) != 0 || !signature_ok(total))
        return -1;

    uint32_t len = total - SIG_BYTES - sizeof(image_header_t);
    uint32_t ver = HDR_PTR->version;
    if (ver <= ops->get_version() || ops->erase(APP_ORIGIN, APP_MAXLEN) != 0)
        return -1;

    for (uint32_t off = 0; off < len; off += 256) {
        uint8_t page[256];
        uint32_t n = len - off < sizeof page ? len - off : sizeof page;
        if (ops->read(SIG_BYTES + sizeof(image_header_t) + off, page, n) != 0)
            return -1;
        if (ops->program(APP_ORIGIN + off, page, n) != 0) // expect: verify-toctou
            return -1;
    }
    return ops->set_version(ver);
}

int ok_update_apply(const flash_ops_t *ops)
{
    uint32_t total;

    if (stage_load(ops, &total) != 0 || !signature_ok(total))
        return -1;

    uint32_t len = total - SIG_BYTES - sizeof(image_header_t);
    if (HDR_PTR->length != len)
        return -1;
    uint32_t ver = HDR_PTR->version;
    if (ver <= ops->get_version())
        return -1;
    if (ops->erase(APP_ORIGIN, APP_MAXLEN) != 0 || ops->program(APP_ORIGIN, BODY_PTR, len) != 0)
        return -1;
    return ops->set_version(ver);
}

int bad_update_apply_checked(const flash_ops_t *ops)
{
    uint32_t total;

    if (stage_load(ops, &total) != 0 || !signature_ok(total))
        return -1;

    uint32_t len = total - SIG_BYTES - sizeof(image_header_t);
    if (HDR_PTR->length != len)
        return -1;
    uint32_t ver = HDR_PTR->version;
    uint32_t current = ops->get_version();
    if (ver - current < 0u)
        return -1;
    if (ops->erase(APP_ORIGIN, APP_MAXLEN) != 0 ||
        ops->program(APP_ORIGIN, BODY_PTR, len) != 0) // expect: rollback
        return -1;
    return ops->set_version(ver);
}

int ok_update_in_pieces(const flash_ops_t *ops)
{
    uint32_t total;

    if (stage_load(ops, &total) != 0 || !signature_ok(total))
        return -1;

    uint32_t len = total - SIG_BYTES - sizeof(image_header_t);
    uint32_t ver = HDR_PTR->version;
    if (HDR_PTR->length != len || ver <= ops->get_version())
        return -1;
    if (ops->erase(APP_ORIGIN, APP_MAXLEN) != 0)
        return -1;

    for (uint32_t off = 0; off < len; off += 256) {
        uint32_t n = len - off < 256 ? len - off : 256;
        if (ops->program(APP_ORIGIN + off, BODY_PTR + off, n) != 0)
            return -1;
    }
    return ops->set_version(ver);
}
