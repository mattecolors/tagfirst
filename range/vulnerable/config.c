/* Flight limits, sent encrypted by the ground station. */
#include <tinycrypt/constants.h>
#include <tinycrypt/ctr_mode.h>

#include "board.h"

int config_from_uart(void) {
    struct tc_aes_key_sched_struct sched;
    uint8_t nonce[16], ct[sizeof(flight_config_t)];
    flight_config_t cfg;

    uart_read(nonce, sizeof(nonce));
    uart_read(ct, sizeof(ct));
    tc_aes128_set_encrypt_key(&sched, keys.config_key);
    tc_ctr_mode((uint8_t *)&cfg, sizeof(cfg), ct, sizeof(ct), nonce, &sched);
    flash_write(CONFIG_ADDR, &cfg, sizeof(cfg));
    return ST_OK;
}
