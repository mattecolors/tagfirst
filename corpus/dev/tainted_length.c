#include "fw.h"

typedef struct __attribute__((packed)) {
    uint8_t type;
    uint16_t len;
    uint8_t body[256];
} packet_t;

typedef struct {
    uint32_t len;
    uint32_t offset;
} hdr_t;

static uint8_t rx[1024];
static uint8_t page[2048];

void bad_memcpy_header_length(void) {
    packet_t p;
    uint8_t out[256];
    uart_read_bytes(0, (uint8_t *)&p, sizeof(p), 100);
    memcpy(out, p.body, p.len); // expect: tainted-length
    use(out);
}

void bad_read_directly(void) {
    uint8_t buf[64];
    uint8_t n;
    MXC_UART_ReadRXFIFO(MXC_UART0, &n, 1);
    MXC_UART_ReadRXFIFO(MXC_UART0, buf, n); // expect: tainted-length
    use(buf);
}

void bad_byte_loop(void) {
    uint8_t buf[128];
    uint16_t n = DL_UART_receiveDataBlocking(UART0) << 8;
    n |= DL_UART_receiveDataBlocking(UART0);
    for (uint16_t i = 0; i < n; i++)
        buf[i] = DL_UART_receiveDataBlocking(UART0); // expect: tainted-length
    use(buf);
}

void bad_pointer_loop(void) {
    uint8_t *p = rx;
    uint32_t left = 0;
    uart_read_bytes(0, (uint8_t *)&left, 4, 100);
    while (left--)
        *p++ = MXC_UART_ReadCharacter(MXC_UART0); // expect: tainted-length
}

void bad_bound_too_large(void) {
    hdr_t h;
    uint8_t small[512];
    uart_read_bytes(0, (uint8_t *)&h, sizeof(h), 100);
    if (h.len > sizeof(rx))
        return;
    memcpy(small, rx, h.len); // expect: tainted-length
    use(small);
}

void bad_offset(void) {
    hdr_t h;
    uint8_t chunk[64];
    uart_read_bytes(0, (uint8_t *)&h, sizeof(h), 100);
    uart_read_bytes(0, chunk, sizeof(chunk), 100);
    memcpy(page + h.offset, chunk, sizeof(chunk)); // expect: tainted-length
}

void bad_echo_overread(void) {
    hdr_t h;
    uint8_t reply[32];
    uart_read_bytes(0, (uint8_t *)&h, sizeof(h), 100);
    fill_status(reply);
    uart_send(reply, h.len); // expect: tainted-length
}

static uint32_t read_length(void) {
    uint32_t n;
    uart_read_bytes(0, (uint8_t *)&n, 4, 100);
    return n;
}

static void store(uint8_t *dst, const uint8_t *src, uint32_t n) {
    memcpy(dst, src, n); // expect: tainted-length
}

void bad_across_functions(void) {
    uint8_t cfg[64];
    uint32_t n = read_length();
    store(cfg, rx, n);
    use(cfg);
}

void bad_checked_after(void) {
    packet_t p;
    uint8_t out[128];
    uart_read_bytes(0, (uint8_t *)&p, sizeof(p), 100);
    memcpy(out, p.body, p.len); // expect: tainted-length
    if (p.len > sizeof(out))
        return;
    use(out);
}

void ok_checked(void) {
    hdr_t h;
    uint8_t out[512];
    uart_read_bytes(0, (uint8_t *)&h, sizeof(h), 100);
    if (h.len > sizeof(out))
        return;
    memcpy(out, rx, h.len);
    use(out);
}

void ok_clamped(void) {
    uint8_t out[512];
    uint32_t n = read_length();
    if (n > sizeof(out))
        n = sizeof(out);
    memcpy(out, rx, n);
    use(out);
}

void ok_byte_cannot_overflow(void) {
    uint8_t buf[256];
    uint8_t n = MXC_UART_ReadCharacter(MXC_UART0);
    MXC_UART_ReadRXFIFO(MXC_UART0, buf, n);
    use(buf);
}

#define MIN(a, b) ((a) < (b) ? (a) : (b))

void ok_chunked(void) {
    uint8_t chunk[64];
    uint32_t left = read_length();
    if (left > 65536)
        return;
    while (left > 0) {
        uint32_t n = MIN(left, sizeof(chunk));
        uart_read_bytes(0, chunk, n, 100);
        flash_simple_write(0x1006C000, chunk, n);
        left -= n;
    }
}

static int valid(const hdr_t *h) {
    if (h->len > 512 || h->offset > 1024)
        return 0;
    return 1;
}

void ok_validated_by_helper(void) {
    hdr_t h;
    uint8_t out[512];
    uart_read_bytes(0, (uint8_t *)&h, sizeof(h), 100);
    if (!valid(&h))
        return;
    memcpy(out, rx, h.len);
    memcpy(page + h.offset, out, 512);
}

void ok_masked(void) {
    uint8_t ring[64];
    uint8_t head = MXC_UART_ReadCharacter(MXC_UART0);
    ring[head & 63] = 1;
    use(ring);
}

void ok_loop_bounded_twice(void) {
    uint8_t buf[128];
    uint32_t n = read_length();
    for (uint32_t i = 0; i < n && i < sizeof(buf); i++)
        buf[i] = MXC_UART_ReadCharacter(MXC_UART0);
    use(buf);
}
