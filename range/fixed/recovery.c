/* Recovery image: a small signed program that can rescue a bricked unit. */
#include <tinycrypt/constants.h>
#include <tinycrypt/sha256.h>

#include "image.h"

static uint8_t image[IMAGE_MAX];

int recovery_from_uart(void) {
    struct tc_sha256_state_struct sha;
    image_hdr_t h;
    uint8_t digest[32];
    uint32_t version;

    uart_read(&h, sizeof(h));
    if (h.magic != MAGIC || h.len < sizeof(version) || h.len > sizeof(image))
        return ST_ERR;
    uart_read(image, h.len);

    tc_sha256_init(&sha);
    tc_sha256_update(&sha, image, h.len);
    tc_sha256_final(digest, &sha);
    if (verify_digest(digest, h.sig) != 0)
        return ST_ERR;
    memcpy(&version, image, sizeof(version));
    if (check_version(version) != 0)
        return ST_ERR;

    flash_write(RECOVERY_SLOT_ADDR, image + sizeof(version), h.len - sizeof(version));
    cpu_jump(RECOVERY_SLOT_ADDR);
    return ST_OK;
}
