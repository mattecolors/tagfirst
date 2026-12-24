#include "fw.h"

#define MAX_BODY 4096
#define TAG_LEN 16

typedef struct {
    uint32_t len;
    uint32_t notes_len;
    uint16_t short_len;
} hdr_t;

static uint8_t body[MAX_BODY];
static hdr_t h;

static void get_header(void) {
    uart_read_bytes(0, (uint8_t *)&h, sizeof(h), 100);
}

int bad_sum_in_check(void) {
    get_header();
    if (h.len + h.notes_len > MAX_BODY) // expect: length-overflow
        return -1;
    uart_read_bytes(0, body, h.len, 100);
    return 0;
}

int bad_header_added(void) {
    get_header();
    if (h.len + sizeof(hdr_t) > MAX_BODY) // expect: length-overflow
        return -1;
    uart_read_bytes(0, body, h.len, 100);
    return 0;
}

int bad_subtract_tag(void) {
    get_header();
    if (h.len > MAX_BODY)
        return -1;
    uart_read_bytes(0, body, h.len - TAG_LEN, 100); // expect: length-overflow
    return 0;
}

uint8_t *bad_allocation(void) {
    get_header();
    uint8_t *p = malloc(h.len + 1); // expect: length-overflow
    if (p)
        uart_read_bytes(0, p, h.len, 100);
    return p;
}

int bad_two_lengths(void) {
    get_header();
    if (h.len > MAX_BODY || h.notes_len > MAX_BODY)
        return -1;
    memcpy(body, body + 64, h.len - h.notes_len); // expect: length-overflow
    return 0;
}

int ok_rearranged(void) {
    get_header();
    if (h.len > MAX_BODY - sizeof(hdr_t))
        return -1;
    uart_read_bytes(0, body, h.len + sizeof(hdr_t), 100);
    return 0;
}

int ok_sixteen_bits_cannot_wrap(void) {
    get_header();
    if (h.short_len + sizeof(hdr_t) > MAX_BODY)
        return -1;
    uart_read_bytes(0, body, h.short_len, 100);
    return 0;
}

int ok_minimum_checked(void) {
    get_header();
    if (h.len < TAG_LEN || h.len > MAX_BODY)
        return -1;
    uart_read_bytes(0, body, h.len - TAG_LEN, 100);
    return 0;
}

int ok_each_checked_then_summed(void) {
    get_header();
    if (h.len > 2048 || h.notes_len > 2048)
        return -1;
    if (h.len + h.notes_len > MAX_BODY)
        return -1;
    uart_read_bytes(0, body, h.len + h.notes_len, 100);
    return 0;
}

int ok_ordered(void) {
    get_header();
    if (h.len > MAX_BODY || h.notes_len > h.len)
        return -1;
    uart_read_bytes(0, body, h.len - h.notes_len, 100);
    return 0;
}
