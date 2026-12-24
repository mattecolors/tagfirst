/* Flight limits, sent encrypted by the ground station. */
#include <tinycrypt/constants.h>
#include <tinycrypt/ctr_mode.h>
#include <tinycrypt/hmac.h>
#include <tinycrypt/utils.h>

#include "board.h"

int config_from_uart(void) {
    struct tc_aes_key_sched_struct sched;
    struct tc_hmac_state_struct mac;
    uint8_t nonce[16], ct[sizeof(flight_config_t)], tag[32], expected[32];
    flight_config_t cfg;

    uart_read(nonce, sizeof(nonce));
    uart_read(ct, sizeof(ct));
    uart_read(tag, sizeof(tag));

    tc_hmac_set_key(&mac, keys.config_mac_key, sizeof(keys.config_mac_key));
    tc_hmac_init(&mac);
    tc_hmac_update(&mac, nonce, sizeof(nonce));
    tc_hmac_update(&mac, ct, sizeof(ct));
    tc_hmac_final(expected, sizeof(expected), &mac);
    if (_compare(expected, tag, sizeof(tag)) != 0)
        return ST_ERR;

    tc_aes128_set_encrypt_key(&sched, keys.config_key);
    tc_ctr_mode((uint8_t *)&cfg, sizeof(cfg), ct, sizeof(ct), nonce, &sched);
    flash_write(CONFIG_ADDR, &cfg, sizeof(cfg));
    return ST_OK;
}
