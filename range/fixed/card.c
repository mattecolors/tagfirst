/* Update from an SD card, for units with no serial cable to hand. */
#include <tinycrypt/constants.h>
#include <tinycrypt/sha256.h>

#include "image.h"

static uint8_t image[IMAGE_MAX];

int update_from_card(void) {
    struct tc_sha256_state_struct sha;
    image_hdr_t h;
    uint8_t digest[32];
    uint32_t version;

    ext_flash_read(EXT_CARD_ADDR, &h, sizeof(h));
    if (h.magic != MAGIC || h.len < sizeof(version) || h.len > sizeof(image))
        return ST_ERR;

    /* The card can be swapped at any moment. Copy once, then trust only the copy. */
    ext_flash_read(EXT_CARD_ADDR + sizeof(h), image, h.len);
    tc_sha256_init(&sha);
    tc_sha256_update(&sha, image, h.len);
    tc_sha256_final(digest, &sha);
    if (verify_digest(digest, h.sig) != 0)
        return ST_ERR;

    memcpy(&version, image, sizeof(version));
    if (check_version(version) != 0)
        return ST_ERR;
    flash_write(APP_ADDR, image + sizeof(version), h.len - sizeof(version));
    flash_write(VERSION_ADDR, &version, sizeof(version));
    return ST_OK;
}
