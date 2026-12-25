#include "fw.h"

static uint8_t store[256];
struct put {
    uint8_t off;
    uint8_t len;
    uint8_t data[128];
};

void bad_offset_plus_length(void) {
    struct put p;
    uart_read_bytes(0, (uint8_t *)&p, sizeof(p), 100);
    if (p.off > 200 || p.len > sizeof(p.data))
        return;
    memcpy(&store[p.off], p.data, p.len); // expect: tainted-length
}

void ok_sum_checked(void) {
    struct put p;
    uart_read_bytes(0, (uint8_t *)&p, sizeof(p), 100);
    if (p.len > sizeof(p.data) || p.off + p.len > sizeof(store))
        return;
    memcpy(&store[p.off], p.data, p.len);
}

void ok_what_is_left(void) {
    struct put p;
    uart_read_bytes(0, (uint8_t *)&p, sizeof(p), 100);
    if (p.len > sizeof(p.data) || p.off > sizeof(store) - p.len)
        return;
    memcpy(store + p.off, p.data, p.len);
}

static int fits(unsigned off, unsigned len) {
    return len <= 128 && off + len <= sizeof(store);
}

void ok_checked_in_helper(void) {
    struct put p;
    uart_read_bytes(0, (uint8_t *)&p, sizeof(p), 100);
    if (!fits(p.off, p.len))
        return;
    memcpy(store + p.off, p.data, p.len);
}

void bad_read_line(void) {
    char cmd[32];
    int i = 0;
    char c;
    while ((c = UARTCharGet(0)) != '\n')
        cmd[i++] = c; // expect: tainted-length
    cmd[0] = 0;
}

void ok_read_line(void) {
    char cmd[32];
    int i = 0;
    char c;
    while ((c = UARTCharGet(0)) != '\n' && i < (int)sizeof(cmd) - 1)
        cmd[i++] = c;
    cmd[i] = 0;
}
