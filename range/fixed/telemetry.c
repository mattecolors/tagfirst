/* Encrypted status report: counter, ciphertext, MAC. */
#include <tinycrypt/constants.h>
#include <tinycrypt/ctr_mode.h>
#include <tinycrypt/hmac.h>

#include "board.h"

typedef struct __attribute__((packed)) {
    uint32_t counter;
    uint8_t body[32];
    uint8_t mac[32];
} report_t;

/* The counter goes to flash before it is used, so a reset can skip a value but
 * never repeat one. */
static uint32_t next_counter(void) {
    uint32_t n;
    flash_read(TX_COUNTER_ADDR, &n, sizeof(n));
    n++; /* blank flash reads as 0xFFFFFFFF, so the first report is number 0 */
    flash_write(TX_COUNTER_ADDR, &n, sizeof(n));
    return n;
}

void telemetry_send(void) {
    struct tc_aes_key_sched_struct sched;
    struct tc_hmac_state_struct mac;
    uint8_t ctr[16] = {0}, status[32] = "lat=35.0564 lon=-80.8437 bat=";
    report_t r;

    uart_read(status + 29, 3); /* battery reading, supplied by the simulator */
    r.counter = next_counter();
    memcpy(ctr, &r.counter, sizeof(r.counter));
    tc_aes128_set_encrypt_key(&sched, keys.telemetry_key);
    tc_ctr_mode(r.body, sizeof(r.body), status, sizeof(status), ctr, &sched);

    tc_hmac_set_key(&mac, keys.telemetry_mac_key, sizeof(keys.telemetry_mac_key));
    tc_hmac_init(&mac);
    tc_hmac_update(&mac, &r, offsetof(report_t, mac));
    tc_hmac_final(r.mac, sizeof(r.mac), &mac);
    uart_write(&r, sizeof(r));
}
