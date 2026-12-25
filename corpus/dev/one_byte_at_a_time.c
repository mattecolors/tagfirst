#include "fw.h"

typedef struct {
    uint8_t state, len, pos;
    uint8_t body[48];
} rx_t;

void bad_feed(rx_t *r, uint8_t b) {
    if (r->state == 0) {
        r->len = b;
        r->pos = 0;
        r->state = 1;
    } else {
        r->body[r->pos++] = b; // expect: tainted-length
        if (r->pos == r->len)
            r->state = 0;
    }
}

void ok_feed(rx_t *r, uint8_t b) {
    if (r->state == 0) {
        if (b > sizeof(r->body))
            return;
        r->len = b;
        r->pos = 0;
        r->state = 1;
    } else {
        r->body[r->pos++] = b;
        if (r->pos == r->len)
            r->state = 0;
    }
}

void bad_count_below_zero(void) {
    static uint8_t note[32];
    uint8_t n = DL_UART_receiveDataBlocking(UART0);
    if (n > sizeof(note))
        return;
    uint8_t body = (uint8_t)(n - 1);
    for (uint8_t i = 0; i < body; i++)
        note[i] = DL_UART_receiveDataBlocking(UART0); // expect: length-overflow
}

void ok_count_from_one(void) {
    static uint8_t note[32];
    uint8_t n = DL_UART_receiveDataBlocking(UART0);
    if (n < 1 || n > sizeof(note))
        return;
    uint8_t body = (uint8_t)(n - 1);
    for (uint8_t i = 0; i < body; i++)
        note[i] = DL_UART_receiveDataBlocking(UART0);
}

void bad_negative_count(void) {
    static uint8_t tag[16];
    int8_t n = (int8_t)DL_UART_receiveDataBlocking(UART0);
    if (n > (int8_t)sizeof(tag))
        return;
    for (uint8_t i = 0; i < (uint8_t)n; i++)
        tag[i] = DL_UART_receiveDataBlocking(UART0); // expect: signed-length
}

int bad_copy_text(char *out) {
    static char name[16];
    char line[80];
    uart_read_bytes(0, line, sizeof(line), 100);
    char *value = strchr(line, '=');
    if (value == NULL)
        return -1;
    strcpy(name, value + 1); // expect: tainted-length
    return 0;
}

int ok_copy_measured_text(char *out) {
    static char name[16];
    char line[80];
    uart_read_bytes(0, line, sizeof(line), 100);
    char *value = strchr(line, '=');
    if (value == NULL || strlen(value) >= sizeof(name))
        return -1;
    strcpy(name, value);
    return 0;
}
