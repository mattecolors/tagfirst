/* Payload plugins (camera, gripper) are too big for RAM, so they stream to flash.
 * They land in the staging area and only a verified plugin is copied to the slot. */
#include <tinycrypt/constants.h>
#include <tinycrypt/sha256.h>

#include "image.h"

int plugin_from_uart(void) {
    struct tc_sha256_state_struct sha;
    image_hdr_t h;
    uint8_t chunk[CHUNK], digest[32];
    uint32_t left, version;

    uart_read(&h, sizeof(h));
    if (h.magic != MAGIC || h.len < CHUNK || h.len > IMAGE_MAX)
        return ST_ERR;

    flash_erase(STAGING_ADDR, IMAGE_MAX);
    left = h.len;
    for (uint32_t off = 0; left > 0; off += CHUNK) {
        uint32_t n = left < CHUNK ? left : CHUNK;
        uart_read(chunk, n);
        flash_write(STAGING_ADDR + off, chunk, n);
        left -= n;
    }

    tc_sha256_init(&sha);
    left = h.len;
    for (uint32_t off = 0; left > 0; off += CHUNK) {
        uint32_t n = left < CHUNK ? left : CHUNK;
        flash_read(STAGING_ADDR + off, chunk, n);
        tc_sha256_update(&sha, chunk, n);
        left -= n;
    }
    tc_sha256_final(digest, &sha);
    if (verify_digest(digest, h.sig) != 0)
        return ST_ERR;
    flash_read(STAGING_ADDR, &version, sizeof(version));
    if (check_version(version) != 0)
        return ST_ERR;

    /* Back to front, so the slot does not look occupied until it is complete. */
    flash_erase(PLUGIN_SLOT_ADDR, IMAGE_MAX);
    for (uint32_t off = (h.len - 1) / CHUNK * CHUNK;; off -= CHUNK) {
        flash_read(STAGING_ADDR + off, chunk, CHUNK);
        flash_write(PLUGIN_SLOT_ADDR + off, chunk, CHUNK);
        if (off == 0)
            break;
    }
    return ST_OK;
}

void plugin_start(void) {
    uint32_t first;
    flash_read(PLUGIN_SLOT_ADDR, &first, sizeof(first));
    if (first != 0xFFFFFFFF)
        cpu_jump(PLUGIN_SLOT_ADDR + sizeof(first));
}
