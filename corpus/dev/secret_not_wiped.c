#include "fw.h"

void bad_never_wiped(Aes *aes, const uint8_t *master) {
    uint8_t k[32]; // expect: secret-not-wiped
    wc_HKDF(WC_SHA256, master, 32, NULL, 0, NULL, 0, k, sizeof(k));
    wc_AesGcmSetKey(aes, k, sizeof(k));
}

void bad_memset_elided(Aes *aes) {
    uint8_t key[32]; // expect: secret-not-wiped
    MXC_FLC_Read(0x1007F000, key, sizeof(key));
    wc_AesGcmSetKey(aes, key, sizeof(key));
    memset(key, 0, sizeof(key));
}

int bad_one_path(Aes *aes, const uint8_t *master) {
    uint8_t k[32]; // expect: secret-not-wiped
    wc_HKDF(WC_SHA256, master, 32, NULL, 0, NULL, 0, k, sizeof(k));
    if (wc_AesGcmSetKey(aes, k, sizeof(k)) != 0)
        return -1;
    wc_ForceZero(k, sizeof(k));
    return 0;
}

int ok_wiped_on_all_paths(Aes *aes, const uint8_t *master) {
    uint8_t k[32];
    int ret;
    wc_HKDF(WC_SHA256, master, 32, NULL, 0, NULL, 0, k, sizeof(k));
    ret = wc_AesGcmSetKey(aes, k, sizeof(k));
    if (ret != 0)
        goto done;
    ret = start(aes);
done:
    mbedtls_platform_zeroize(k, sizeof(k));
    return ret;
}

void ok_volatile_loop(Aes *aes, const uint8_t *master) {
    uint8_t k[32];
    wc_HKDF(WC_SHA256, master, 32, NULL, 0, NULL, 0, k, sizeof(k));
    wc_AesGcmSetKey(aes, k, sizeof(k));
    volatile uint8_t *p = k;
    for (size_t i = 0; i < sizeof(k); i++)
        p[i] = 0;
}

void ok_nothing_secret(void) {
    uint8_t buf[32];
    memset(buf, 0, sizeof(buf));
    uart_send(buf, sizeof(buf));
}

void ok_never_returns(Aes *aes, const uint8_t *master) {
    uint8_t k[32];
    wc_HKDF(WC_SHA256, master, 32, NULL, 0, NULL, 0, k, sizeof(k));
    wc_AesGcmSetKey(aes, k, sizeof(k));
    while (1)
        poll(aes);
}
