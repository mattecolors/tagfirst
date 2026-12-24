#include "board.h"

keystore_t keys;

void reply(uint8_t status) { uart_write(&status, 1); }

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
        case 'B':
            cpu_jump(APP_ADDR);
            break;
        default:
            reply(ST_ERR);
        }
    }
}
