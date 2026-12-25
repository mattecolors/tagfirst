#include "fw.h"

void bad_nonce_may_be_old(WC_RNG *rng, uint8_t *nonce) {
    wc_RNG_GenerateBlock(rng, nonce, 12); // expect: rng-ignored
}

int bad_session_key(uint8_t *key) {
    psa_generate_random(key, 32); // expect: rng-ignored
    return 0;
}

int ok_tested(WC_RNG *rng, uint8_t *nonce) {
    if (wc_RNG_GenerateBlock(rng, nonce, 12) != 0)
        return -1;
    return 0;
}

static int fill(WC_RNG *rng, uint8_t *out) {
    return wc_RNG_GenerateBlock(rng, out, 32);
}

int ok_wrapper_passes_it_on(WC_RNG *rng, uint8_t *out) {
    int ret = fill(rng, out);
    if (ret)
        return ret;
    return 0;
}

void ok_cannot_fail(uint8_t *out) {
    randombytes_buf(out, 32);
}
