/* Written after the tag rules-frozen. The analyzer changed after these were first run. */
#include "../dev/fw.h"

#define RX_MAX 128

struct tlv {
    uint8_t type;
    uint8_t len;
    uint8_t value[];
};

struct request {
    uint16_t offset;
    uint16_t length;
    uint8_t payload[RX_MAX];
};

static uint8_t rx[RX_MAX];
static uint8_t params[1024];
static struct request req;

static uint16_t get_be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

void bad_big_endian_length(void) {
    uint8_t line[100];
    MXC_UART_ReadRXFIFO(MXC_UART0, rx, sizeof(rx));
    uint16_t n = get_be16(rx);
    memcpy(line, rx + 2, n); // expect: tainted-length
    use(line);
}

void bad_tlv_walk(void) {
    uint8_t name[16];
    MXC_UART_ReadRXFIFO(MXC_UART0, rx, sizeof(rx));
    const uint8_t *p = rx;
    while (p < rx + sizeof(rx)) {
        const struct tlv *t = (const struct tlv *)p;
        if (t->type == 1)
            memcpy(name, t->value, t->len); // expect: tainted-length
        p += 2 + t->len;
    }
    use(name);
}

int bad_offset_and_length_checked_apart(void) {
    HAL_UART_Receive(&huart1, (uint8_t *)&req, sizeof(req), 1000);
    if (req.offset > sizeof(params) || req.length > RX_MAX)
        return -1;
    memcpy(params + req.offset, req.payload, req.length); // expect: tainted-length
    return 0;
}

int ok_offset_and_length_together(void) {
    HAL_UART_Receive(&huart1, (uint8_t *)&req, sizeof(req), 1000);
    if (req.length > RX_MAX || req.offset > sizeof(params) - req.length)
        return -1;
    memcpy(params + req.offset, req.payload, req.length);
    return 0;
}

void bad_until_newline(void) {
    char cmd[32];
    int i = 0;
    char c;
    while ((c = UARTCharGet(UART0_BASE)) != '\n')
        cmd[i++] = c; // expect: tainted-length
    cmd[i] = 0;
    run(cmd);
}

void ok_until_newline(void) {
    char cmd[32];
    unsigned i = 0;
    char c;
    while ((c = UARTCharGet(UART0_BASE)) != '\n') {
        if (i < sizeof(cmd) - 1)
            cmd[i++] = c;
    }
    cmd[i] = 0;
    run(cmd);
}

int bad_payload_smaller_than_header(void) {
    uint32_t total;
    static uint8_t out[4096];
    fread(&total, 4, 1, link);
    if (total > sizeof(out))
        return -1;
    fread(out, 1, 4, link);
    size_t body = total - 8;
    memmove(out, out + 8, body); // expect: length-overflow
    return 0;
}

int bad_count_times_size(void) {
    uint32_t count;
    uart_read_bytes(0, (uint8_t *)&count, 4, 100);
    if (count * 16 > sizeof(params)) // expect: length-overflow
        return -1;
    for (uint32_t i = 0; i < count; i++)
        uart_read_bytes(0, params + i * 16, 16, 100);
    return 0;
}

int ok_count_limited(void) {
    uint32_t count;
    uart_read_bytes(0, (uint8_t *)&count, 4, 100);
    if (count > sizeof(params) / 16)
        return -1;
    for (uint32_t i = 0; i < count; i++)
        uart_read_bytes(0, params + i * 16, 16, 100);
    return 0;
}

int ok_enum_dispatch(void) {
    static const uint8_t reply_len[4] = {1, 4, 8, 16};
    uint8_t op = MXC_UART_ReadCharacter(MXC_UART0);
    if (op >= 4)
        return -1;
    uart_send(params, reply_len[op]);
    return 0;
}

void ok_do_while_clamped(void) {
    uint8_t buf[RX_MAX];
    int want = MXC_UART_ReadCharacter(MXC_UART0);
    want = want < 0 ? 0 : want > RX_MAX ? RX_MAX : want;
    MXC_UART_ReadRXFIFO(MXC_UART0, buf, want);
    use(buf);
}

int bad_negative_index(void) {
    int8_t slot;
    MXC_UART_ReadRXFIFO(MXC_UART0, (uint8_t *)&slot, 1);
    if (slot > 7)
        return -1;
    params[slot * 128] = 0; // expect: signed-length
    return 0;
}
