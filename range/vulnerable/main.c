#include "board.h"

keystore_t keys;

static uint8_t ram_image[IMAGE_MAX];

void reply(uint8_t status) { uart_write(&status, 1); }

/* Factory test: load an image straight into RAM and run it. */
static void ram_boot(void) {
    uint32_t len;
    uart_read(&len, sizeof(len));
    if (len > sizeof(ram_image)) {
        reply(ST_ERR);
        return;
    }
    uart_read(ram_image, len);
    cpu_jump_ram(ram_image);
}

int main(void) {
    uint8_t cmd;

    flash_read(KEYSTORE_ADDR, &keys, sizeof(keys));
    plugin_start();

    while (1) {
        uart_read(&cmd, 1);
        switch (cmd) {
        case 'U':
            reply(update_from_uart());
            break;
        case 'S':
            reply(update_from_card());
            break;
        case 'R':
            reply(recovery_from_uart());
            break;
        case 'P':
            reply(plugin_from_uart());
            break;
        case 'C':
            reply(config_from_uart());
            break;
        case 'T':
            telemetry_send();
            break;
        case 'D':
            reply(debug_unlock());
            break;
        case 'M':
            reply(maintenance_login());
            break;
        case 'L':
            flight_log_read();
            break;
        case 'X':
            ram_boot();
            break;
        case 'B':
            cpu_jump(APP_ADDR);
            break;
        default:
            reply(ST_ERR);
        }
    }
}
