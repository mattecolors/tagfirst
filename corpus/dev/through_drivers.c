#include "fw.h"

/* Work done through small wrappers and driver tables, where the mistake is in the
 * call and not in the helper that carries it out. */

#define APP_FLASH 0x08010000u

typedef struct {
    int (*read)(uint32_t at, void *to, uint32_t n);
    int (*program)(uint32_t at, const void *from, uint32_t n);
} spi_flash_driver_t;

static uint8_t image[4096];

static int link_read(uint8_t *to, uint16_t n) {
    return HAL_UART_Receive(&huart1, to, n, 100);
}

void bad_length_given_to_wrapper(void) {
    uint8_t body[64], n;
    link_read(&n, 1);
    link_read(body, n); // expect: tainted-length
}

void ok_sum_of_two_bytes(void) {
    uint8_t body[64], h[2];
    link_read(h, 2);
    if (h[0] + h[1] > sizeof(body))
        return;
    link_read(body, h[1]);
}

int bad_checked_copy_is_not_the_one_used(const spi_flash_driver_t *drv, uint32_t n) {
    uint8_t page[256];
    if (n > sizeof(image) || drv->read(0, image, n) != 0)
        return -1;
    if (crypto_eddsa_check(image, vendor_pk, image + 64, n - 64) != 0)
        return -1;
    for (uint32_t at = 64; at < n; at += sizeof(page)) {
        drv->read(at, page, sizeof(page));
        drv->program(APP_FLASH + at, page, sizeof(page)); // expect: verify-toctou
    }
    return 0;
}

static void program_word(uint32_t at, uint32_t value) {
    *(volatile uint32_t *)at = value;
}

void bad_word_by_word(void) {
    for (uint32_t i = 0; i < 1024; i += 4) {
        uint32_t w;
        link_read((uint8_t *)&w, 4);
        program_word(APP_FLASH + i, w); // expect: unverified-image
    }
}

static void clear(void *p, size_t n) {
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
}

int bad_one_way_out_forgets(Hmac *h, Aes *aes) {
    uint8_t session_key[32]; // expect: secret-not-wiped
    if (wc_HmacFinal(h, session_key) != 0) {
        clear(session_key, sizeof(session_key));
        return -1;
    }
    wc_AesGcmSetKey(aes, session_key, 32);
    return 0;
}

int ok_all_ways_out_clear(Hmac *h, Aes *aes) {
    uint8_t session_key[32];
    int ret = wc_HmacFinal(h, session_key);
    if (ret == 0)
        ret = wc_AesGcmSetKey(aes, session_key, 32);
    clear(session_key, sizeof(session_key));
    return ret;
}

int bad_result_returned_too_late(const uint8_t *msg) {
    int status = psa_verify_message(operator_key, ALG, msg, 16, msg + 16, 64); // expect: verify-ignored
    open_valve(msg);
    return status;
}

int ok_result_first(const uint8_t *msg) {
    int status = psa_verify_message(operator_key, ALG, msg, 16, msg + 16, 64);
    if (status != 0)
        return status;
    open_valve(msg);
    return 0;
}
