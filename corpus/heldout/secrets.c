/* Written after the tag rules-frozen. The analyzer changed after these were first run. */
#include "../dev/fw.h"

typedef struct {
    uint8_t wrap_key[16];
    uint8_t mac_key[32];
} device_keys_t;

static const device_keys_t factory = { // expect: hardcoded-key
    .wrap_key = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
    .mac_key = {0xc3, 0x1f, 0x77, 0x0a, 0x5e, 0x92, 0xd4, 0x68, 0x3b, 0xe1, 0x46, 0xaf, 0x09, 0x75, 0xbc, 0x20,
                0x8d, 0xf6, 0x14, 0x5a, 0xeb, 0x37, 0xc9, 0x61, 0x02, 0x9e, 0x73, 0xd8, 0x4c, 0xb5, 0x18, 0xf0},
};

void bad_struct_of_keys(mbedtls_aes_context *aes) {
    mbedtls_aes_setkey_enc(aes, factory.wrap_key, 128);
}

int bad_admin_password(void) {
    char line[24];
    uart_read_bytes(0, line, sizeof(line), 100);
    return strncmp(line, "s3rvice-login", 13) == 0; // expect: timing-compare
}

static int tags_differ(const uint8_t *x, const uint8_t *y) {
    int n = 16;
    while (n--) {
        if (*x++ != *y++) // expect: timing-compare
            return 1;
    }
    return 0;
}

int bad_cmac_walk(Cmac *c, const uint8_t *msg, const uint8_t *tag) {
    uint8_t mine[16];
    word32 sz = 16;
    wc_CmacUpdate(c, msg, 32);
    wc_CmacFinal(c, mine, &sz);
    return tags_differ(mine, tag);
}

void bad_key_in_struct_left_behind(const uint8_t *master, uint8_t *out) {
    struct {
        uint8_t enc[16];
        uint8_t mac[16];
    } sub; // expect: secret-not-wiped
    mbedtls_hkdf(NULL, NULL, 0, master, 32, NULL, 0, (uint8_t *)&sub, sizeof(sub));
    mbedtls_md_hmac(NULL, sub.mac, 16, out, 64, out + 64);
}

void ok_wipe_through_helper(const uint8_t *master, uint8_t *out) {
    uint8_t okm[32];
    mbedtls_hkdf(NULL, NULL, 0, master, 32, NULL, 0, okm, sizeof(okm));
    mbedtls_md_hmac(NULL, okm, 32, out, 64, out + 64);
    explicit_bzero(okm, sizeof(okm));
}

void bad_seeded_session_id(void) {
    uint8_t session_id[8];
    srand(xTaskGetTickCount());
    for (unsigned i = 0; i < sizeof(session_id); i++)
        session_id[i] = rand() & 0xff; // expect: weak-rng
    uart_send(session_id, sizeof(session_id));
}

void bad_log_through_format(const uint8_t *master) {
    uint8_t derived[32];
    wc_HKDF(WC_SHA256, master, 32, NULL, 0, NULL, 0, derived, 32);
    printf("k=%02x%02x\n", derived[0], derived[1]); // expect: secret-logged
    wc_ForceZero(derived, 32);
}

int ok_sequence_compare(const uint8_t *seq, const uint8_t *last_seq) {
    return memcmp(seq, last_seq, 8) > 0;
}

void bad_uid_as_key(tc_aes_key_sched_t sched) {
    uint32_t id[4];
    id[0] = HAL_GetUIDw0();
    id[1] = HAL_GetUIDw1();
    id[2] = HAL_GetUIDw2();
    id[3] = 0;
    tc_aes128_set_encrypt_key(sched, (const uint8_t *)id); // expect: weak-kdf
}

void ok_random_salt(uint8_t *record, const uint8_t *pw) {
    uint8_t salt[16], hash[32];
    trng_fill(salt, sizeof(salt));
    wc_PBKDF2(hash, pw, 12, salt, 16, 100000, 32, WC_SHA256);
    memcpy(record, salt, 16);
    memcpy(record + 16, hash, 32);
    wc_ForceZero(hash, sizeof(hash));
}
