/* Firmware update over UART: header, release notes, encrypted image. */
#include <tinycrypt/constants.h>
#include <tinycrypt/ctr_mode.h>
#include <tinycrypt/sha256.h>

#include "image.h"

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
    return verify_digest(digest, h->sig) == 0;
}

static void decrypt_image(const update_hdr_t *h) {
    uint8_t ctr[16];
    struct tc_aes_key_sched_struct sched;
    memcpy(ctr, h->nonce, sizeof(ctr)); /* random per release, chosen by the packer */
    tc_aes128_set_encrypt_key(&sched, keys.image_key);
    tc_ctr_mode(plain, h->fw_len, image, h->fw_len, ctr, &sched);
}

int update_from_uart(void) {
    update_hdr_t h;
    uint8_t notes[NOTES_MAX];

    uart_read(&h, sizeof(h));
    if (h.magic != MAGIC)
        return ST_ERR;
    if (h.notes_len > sizeof(notes) || h.fw_len > sizeof(image))
        return ST_ERR;

    uart_read(notes, h.notes_len);
    uart_read(image, h.fw_len);

    if (!signature_ok(&h, notes))
        return ST_ERR;
    if (check_version(h.version) != 0)
        return ST_ERR;

    decrypt_image(&h);
    flash_write(APP_ADDR, plain, h.fw_len);
    flash_write(VERSION_ADDR, &h.version, sizeof(h.version));
    return ST_OK;
}
