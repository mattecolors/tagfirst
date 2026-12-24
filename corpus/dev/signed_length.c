#include "fw.h"

typedef struct {
    int len;
    int16_t count;
} cmd_t;

static uint8_t store[512];
static cmd_t c;

static void get_cmd(void) {
    uart_read_bytes(0, (uint8_t *)&c, sizeof(c), 100);
}

int bad_signed_compare(const uint8_t *src) {
    get_cmd();
    if (c.len > 512)
        return -1;
    memcpy(store, src, c.len); // expect: signed-length
    return 0;
}

int bad_short(const uint8_t *src) {
    get_cmd();
    if (c.count > (int)sizeof(store))
        return -1;
    memcpy(store, src, c.count); // expect: signed-length
    return 0;
}

void bad_index(uint8_t v) {
    get_cmd();
    if (c.len >= 512)
        return;
    store[c.len] = v; // expect: signed-length
}

int ok_both_ends(const uint8_t *src) {
    get_cmd();
    if (c.len < 0 || c.len > 512)
        return -1;
    memcpy(store, src, c.len);
    return 0;
}

int ok_cast_before_check(const uint8_t *src) {
    get_cmd();
    uint32_t n = (uint32_t)c.len;
    if (n > sizeof(store))
        return -1;
    memcpy(store, src, n);
    return 0;
}
