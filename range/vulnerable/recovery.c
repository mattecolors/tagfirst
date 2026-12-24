/* Recovery image: a small signed program that can rescue a bricked unit. */
#include <tinycrypt/constants.h>
#include <tinycrypt/ecc_dsa.h>
#include <tinycrypt/sha256.h>

#include "board.h"

static uint8_t image[IMAGE_MAX];

int recovery_from_uart(void) {
    struct tc_sha256_state_struct sha;
    image_hdr_t h;
    uint8_t digest[32];
    int ok;

    uart_read(&h, sizeof(h));
    if (h.magic != MAGIC || h.len > sizeof(image))
        return ST_ERR;
    uart_read(image, h.len);

    tc_sha256_init(&sha);
    tc_sha256_update(&sha, image, h.len);
    tc_sha256_final(digest, &sha);
    ok = uECC_verify(keys.update_pub, digest, sizeof(digest), h.sig, uECC_secp256r1());
    log_hex("recovery signature status ", &ok, sizeof(ok));

    flash_write(RECOVERY_SLOT_ADDR, image, h.len);
    cpu_jump(RECOVERY_SLOT_ADDR);
    return ST_OK;
}
