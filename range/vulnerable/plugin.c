/* Payload plugins (camera, gripper) are too big for RAM, so they stream to flash. */
#include <tinycrypt/constants.h>
#include <tinycrypt/ecc_dsa.h>
#include <tinycrypt/sha256.h>

#include "board.h"

int plugin_from_uart(void) {
    struct tc_sha256_state_struct sha;
    image_hdr_t h;
    uint8_t chunk[CHUNK], digest[32];
    uint32_t left;

    uart_read(&h, sizeof(h));
    if (h.magic != MAGIC || h.len > IMAGE_MAX)
        return ST_ERR;

    flash_erase(PLUGIN_SLOT_ADDR, IMAGE_MAX);
    tc_sha256_init(&sha);
    left = h.len;
    for (uint32_t off = 0; left > 0; off += CHUNK) {
        uint32_t n = left < CHUNK ? left : CHUNK;
        uart_read(chunk, n);
        tc_sha256_update(&sha, chunk, n);
        flash_write(PLUGIN_SLOT_ADDR + off, chunk, n);
        left -= n;
    }
    tc_sha256_final(digest, &sha);

    if (!uECC_verify(keys.update_pub, digest, sizeof(digest), h.sig, uECC_secp256r1())) {
        flash_erase(PLUGIN_SLOT_ADDR, IMAGE_MAX);
        return ST_ERR;
    }
    return ST_OK;
}

void plugin_start(void) {
    uint32_t first;
    flash_read(PLUGIN_SLOT_ADDR, &first, sizeof(first));
    if (first != 0xFFFFFFFF)
        cpu_jump(PLUGIN_SLOT_ADDR);
}
