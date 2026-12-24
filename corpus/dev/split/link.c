#include "link.h"

int link_read_header(frame_t *f) {
    for (size_t i = 0; i < sizeof(*f); i++)
        ((uint8_t *)f)[i] = MXC_UART_ReadCharacter(MXC_UART1);
    return f->cmd != 0 ? 0 : -1;
}

int link_read_body(const frame_t *f, uint8_t *dst) {
    for (uint32_t i = 0; i < f->len; i++)
        dst[i] = MXC_UART_ReadCharacter(MXC_UART1); // expect: tainted-length
    return 0;
}
