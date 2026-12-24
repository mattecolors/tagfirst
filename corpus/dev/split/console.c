#include "link.h"

void bad_console_handle(void) {
    frame_t f;
    uint8_t line[80];
    if (link_read_header(&f) != 0)
        return;
    link_read_body(&f, line);
    run(line);
}
