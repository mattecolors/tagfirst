#include "../dev/fw.h"

#define SECTOR 4096u

struct blob { uint32_t count; uint32_t stride; uint32_t header; };
static uint8_t arena[SECTOR];

void bad_multiply(void) {
    struct blob b;
    uart_read_bytes(0, (uint8_t *)&b, sizeof(b), 100);
    if (b.count * b.stride > SECTOR) // expect: length-overflow
        return;
    uart_read_bytes(0, arena, 64, 100);
}

void bad_subtract_header(void) {
    struct blob b;
    uart_read_bytes(0, (uint8_t *)&b, sizeof(b), 100);
    if (b.count > SECTOR)
        return;
    uint32_t body = b.count - 16; // expect: length-overflow
    uart_read_bytes(0, arena, body, 100);
}

void bad_signed_compare(void) {
    int16_t n;
    uart_read_bytes(0, (uint8_t *)&n, sizeof(n), 100);
    if (n > (int16_t)sizeof(arena))
        return;
    uart_read_bytes(0, arena, n, 100); // expect: signed-length
}

void ok_multiply_small(void) {
    struct blob b;
    uart_read_bytes(0, (uint8_t *)&b, sizeof(b), 100);
    if (b.count > 16 || b.stride > 64)
        return;
    uart_read_bytes(0, arena, b.count * b.stride, 100);
}

void ok_subtract_checked(void) {
    struct blob b;
    uart_read_bytes(0, (uint8_t *)&b, sizeof(b), 100);
    if (b.count < 16 || b.count > SECTOR)
        return;
    uart_read_bytes(0, arena, b.count - 16, 100);
}
