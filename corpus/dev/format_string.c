#include "fw.h"

void bad_echo(void) {
    char line[64];
    uart_read_bytes(0, line, sizeof(line) - 1, 100);
    line[63] = 0;
    printf(line); // expect: format-string
}

void bad_label(char *out) {
    char name[16];
    uart_read_bytes(0, name, 15, 100);
    name[15] = 0;
    snprintf(out, 32, name); // expect: format-string
}

void ok_as_argument(void) {
    char line[64];
    uart_read_bytes(0, line, sizeof(line) - 1, 100);
    line[63] = 0;
    printf("%s", line);
}

void ok_own_table(int code) {
    static const char *const messages[] = {"ok %d\n", "failed %d\n"};
    printf(messages[code & 1], code);
}
