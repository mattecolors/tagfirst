#include "../fw.h"

typedef struct {
    uint8_t cmd;
    uint32_t len;
} frame_t;

int link_read_header(frame_t *f);
int link_read_body(const frame_t *f, uint8_t *dst);
void console_handle(void);
