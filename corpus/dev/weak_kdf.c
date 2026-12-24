#include "fw.h"

void bad_hash_of_pin(Aes *aes, const char *pin) {
    uint8_t k[32];
    char entered[8];
    uart_read_bytes(0, entered, sizeof(entered), 100);
    wc_Sha256Hash((const byte *)entered, sizeof(entered), k);
    wc_AesGcmSetKey(aes, k, sizeof(k)); // expect: weak-kdf
    wc_ForceZero(k, sizeof(k));
}

void bad_serial_number(mbedtls_gcm_context *gcm) {
    uint8_t usn[16], k[32];
    MXC_SYS_GetUSN(usn, NULL);
    mbedtls_sha256(usn, sizeof(usn), k, 0);
    mbedtls_gcm_setkey(gcm, 2, k, 256); // expect: weak-kdf
    mbedtls_platform_zeroize(k, sizeof(k));
}

void bad_few_iterations(Aes *aes, const uint8_t *pass, const uint8_t *salt) {
    uint8_t k[32];
    wc_PBKDF2(k, pass, 6, salt, 16, 100, 32, WC_SHA256); // expect: weak-kdf
    wc_AesGcmSetKey(aes, k, sizeof(k));
    wc_ForceZero(k, sizeof(k));
}

void ok_many_iterations(Aes *aes, const uint8_t *pass, const uint8_t *salt) {
    uint8_t k[32];
    wc_PBKDF2(k, pass, 6, salt, 16, 200000, 32, WC_SHA256);
    wc_AesGcmSetKey(aes, k, sizeof(k));
    wc_ForceZero(k, sizeof(k));
}

void ok_subkey_of_master(Aes *aes, const uint8_t *master) {
    uint8_t k[32];
    wc_Sha256 sha;
    wc_InitSha256(&sha);
    wc_Sha256Update(&sha, master, 32);
    wc_Sha256Update(&sha, (const byte *)"telemetry", 9);
    wc_Sha256Final(&sha, k);
    wc_AesGcmSetKey(aes, k, sizeof(k));
    wc_ForceZero(k, sizeof(k));
}

void ok_hkdf(Aes *aes, const uint8_t *master) {
    uint8_t k[32];
    wc_HKDF(WC_SHA256, master, 32, NULL, 0, (const byte *)"boot", 4, k, sizeof(k));
    wc_AesGcmSetKey(aes, k, sizeof(k));
    wc_ForceZero(k, sizeof(k));
}
