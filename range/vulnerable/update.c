/* Firmware update over UART: header, release notes, encrypted image. */
#include <tinycrypt/constants.h>
#include <tinycrypt/ctr_mode.h>
#include <tinycrypt/ecc_dsa.h>
#include <tinycrypt/sha256.h>

#include "board.h"

static uint8_t image[IMAGE_MAX];
static uint8_t plain[IMAGE_MAX];

static int signature_ok(const update_hdr_t *h, const uint8_t *notes) {
    struct tc_sha256_state_struct sha;
    uint8_t digest[32];
    tc_sha256_init(&sha);
    tc_sha256_update(&sha, (const uint8_t *)h, offsetof(update_hdr_t, sig));
    tc_sha256_update(&sha, notes, h->notes_len);
    tc_sha256_update(&sha, image, h->fw_len);
    tc_sha256_final(digest, &sha);
    return uECC_verify(keys.update_pub, digest, sizeof(digest), h->sig, uECC_secp256r1());
}

static void decrypt_image(uint32_t len) {
    uint8_t ctr[16] = {0};
    struct tc_aes_key_sched_struct sched;
    tc_aes128_set_encrypt_key(&sched, keys.image_key);
    tc_ctr_mode(plain, len, image, len, ctr, &sched);
}

int update_from_uart(void) {
    update_hdr_t h;
    uint8_t notes[NOTES_MAX];
    uint32_t installed;

    uart_read(&h, sizeof(h));
    if (h.magic != MAGIC)
        return ST_ERR;
    if (h.fw_len + h.notes_len > IMAGE_MAX)
        return ST_ERR;

    uart_read(notes, h.notes_len);
    uart_read(image, h.fw_len);

    if (!signature_ok(&h, notes))
        return ST_ERR;

    flash_read(VERSION_ADDR, &installed, sizeof(installed));
    /* version 0 marks a development build, which may go on any unit */
    if (h.version != 0 && installed != 0xFFFFFFFF && h.version < installed)
        return ST_ERR;

    decrypt_image(h.fw_len);
    flash_write(APP_ADDR, plain, h.fw_len);
    flash_write(VERSION_ADDR, &h.version, sizeof(h.version));
    return ST_OK;
}
