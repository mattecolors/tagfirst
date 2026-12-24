/* Update from an SD card, for units with no serial cable to hand. */
#include <tinycrypt/constants.h>
#include <tinycrypt/ecc_dsa.h>
#include <tinycrypt/sha256.h>

#include "board.h"

int update_from_card(void) {
    struct tc_sha256_state_struct sha;
    image_hdr_t h;
    uint8_t chunk[CHUNK], digest[32];

    ext_flash_read(EXT_CARD_ADDR, &h, sizeof(h));
    if (h.magic != MAGIC || h.len > IMAGE_MAX)
        return ST_ERR;

    tc_sha256_init(&sha);
    for (uint32_t off = 0; off < h.len; off += CHUNK) {
        uint32_t n = h.len - off < CHUNK ? h.len - off : CHUNK;
        ext_flash_read(EXT_CARD_ADDR + sizeof(h) + off, chunk, n);
        tc_sha256_update(&sha, chunk, n);
    }
    tc_sha256_final(digest, &sha);
    if (uECC_verify(keys.update_pub, digest, sizeof(digest), h.sig, uECC_secp256r1()) != 1)
        return ST_ERR;

    for (uint32_t off = 0; off < h.len; off += CHUNK) {
        uint32_t n = h.len - off < CHUNK ? h.len - off : CHUNK;
        ext_flash_read(EXT_CARD_ADDR + sizeof(h) + off, chunk, n);
        flash_write(APP_ADDR + off, chunk, n);
    }
    return ST_OK;
}
