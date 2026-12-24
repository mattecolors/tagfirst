#include "image.h"

#include <tinycrypt/constants.h>
#include <tinycrypt/ecc_dsa.h>

int verify_digest(const uint8_t digest[32], const uint8_t sig[64]) {
    if (uECC_verify(keys.update_pub, digest, 32, sig, uECC_secp256r1()) != 1)
        return -1;
    return 0;
}

int check_version(uint32_t version) {
    uint32_t installed;
    flash_read(VERSION_ADDR, &installed, sizeof(installed));
    if (installed == 0xFFFFFFFF) /* blank flash: nothing installed yet */
        installed = 0;
    if (version < installed)
        return -1;
    return 0;
}
