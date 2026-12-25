#include "../dev/fw.h"

#define FRAME_MAX 256

typedef struct __attribute__((packed)) {
    uint8_t  type;
    uint16_t size;
    uint8_t  payload[FRAME_MAX];
} frame_t;

static uint8_t telemetry[64];
static frame_t rx;

static int frame_get(frame_t *f) {
    return HAL_UART_Receive(&huart2, (uint8_t *)f, sizeof(*f), 1000);
}

static void put(uint8_t *to, const uint8_t *from, size_t n) {
    memcpy(to, from, n);
}

void bad_copy_in_helper(void) {
    if (frame_get(&rx) != 0)
        return;
    put(telemetry, rx.payload, rx.size); // expect: tainted-length
}

void bad_checked_against_wrong_buffer(void) {
    uint8_t reply[32];
    if (frame_get(&rx) != 0)
        return;
    if (rx.size > FRAME_MAX)
        return;
    memcpy(reply, rx.payload, rx.size); // expect: tainted-length
    HAL_UART_Transmit(&huart2, reply, sizeof(reply), 100);
}

void bad_loop_bound(void) {
    uint8_t name[16];
    uint8_t n;
    HAL_UART_Receive(&huart2, &n, 1, 1000);
    for (uint8_t i = 0; i < n; i++)
        HAL_UART_Receive(&huart2, &name[i], 1, 1000); // expect: tainted-length
    HAL_UART_Transmit(&huart2, name, sizeof(name), 100);
}

void ok_clamped(void) {
    uint8_t reply[32] = {0};
    if (frame_get(&rx) != 0)
        return;
    size_t n = rx.size;
    if (n > sizeof(reply))
        n = sizeof(reply);
    memcpy(reply, rx.payload, n);
    HAL_UART_Transmit(&huart2, reply, sizeof(reply), 100);
}

void ok_masked(void) {
    uint8_t reply[32] = {0};
    if (frame_get(&rx) != 0)
        return;
    memcpy(reply, rx.payload, rx.size & 0x1f);
    HAL_UART_Transmit(&huart2, reply, sizeof(reply), 100);
}

void ok_switch_on_size(void) {
    uint8_t reply[32] = {0};
    if (frame_get(&rx) != 0)
        return;
    switch (rx.size) {
    case 8:
    case 16:
    case 32:
        memcpy(reply, rx.payload, rx.size);
        break;
    default:
        return;
    }
    HAL_UART_Transmit(&huart2, reply, sizeof(reply), 100);
}
