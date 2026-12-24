#include "fw.h"

static uint8_t challenge[16];

void bad_rand_challenge(void) {
    for (int i = 0; i < 16; i++)
        challenge[i] = rand(); // expect: weak-rng
    uart_send(challenge, 16);
}

void bad_tick_nonce(const uint8_t *key, const uint8_t *msg, uint8_t *out, uint8_t *tag) {
    uint8_t n[12] = {0};
    uint32_t t = HAL_GetTick(); // expect: weak-rng
    memcpy(n, &t, 4);
    wc_ChaCha20Poly1305_Encrypt(key, n, NULL, 0, msg, 32, out, tag);
}

void bad_rand_key(Aes *aes) {
    uint8_t k[16];
    for (int i = 0; i < 16; i++)
        k[i] = (uint8_t)(rand() >> 7); // expect: weak-rng
    wc_AesGcmSetKey(aes, k, 16);
    wc_ForceZero(k, 16);
}

void ok_trng(void) {
    MXC_TRNG_Random(challenge, sizeof(challenge));
    uart_send(challenge, 16);
}

int ok_rand_for_backoff(void) {
    int delay_ms = rand() % 100;
    return delay_ms;
}
