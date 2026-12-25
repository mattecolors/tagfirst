/* Password-manager dongle, GD32F450, wolfCrypt. The vault key is wrapped under a key from the user PIN. */
#include "fw.h"

#define DEK_LEN       32
#define PBKDF2_ITER   210000

typedef struct { byte salt[16]; byte iv[12]; byte tag[16]; byte ct[DEK_LEN]; } wrap_t;
typedef enum { V_OK = 0, V_CRYPTO, V_PIN, V_NVM } vault_rc;

int fmc_store_wrap(const wrap_t *w);
int fmc_load_wrap(wrap_t *w);
int fmc_load_seed_blob(byte iv[12], byte tag[16], byte ct[32]);
int usb_hid_type_hex(const byte *p, word32 n);
bool button_confirm(const char *text);
bool pin_attempt_allowed(void); /* counts in flash, doubles the delay each time */
extern WC_RNG g_rng;
static byte s_dek[DEK_LEN];

static int gcm_run(bool seal, const byte *key, const byte iv[12], const byte *in, byte *out, byte tag[16])
{
    Aes aes;
    int rc = wc_AesInit(&aes, NULL, INVALID_DEVID);

    if (rc != 0)
        return rc;
    rc = wc_AesGcmSetKey(&aes, key, 32);
    if (rc == 0)
        rc = seal ? wc_AesGcmEncrypt(&aes, out, in, 32, iv, 12, tag, 16, NULL, 0)
                  : wc_AesGcmDecrypt(&aes, out, in, 32, iv, 12, tag, 16, NULL, 0);
    wc_AesFree(&aes);
    ForceZero(&aes, sizeof aes);
    return rc;
}

vault_rc bad_vault_unlock(const char *pin, word32 pin_len)
{
    wc_Sha256 sha;
    wrap_t w;
    byte kek[32];
    int rc;

    if (!pin_attempt_allowed() || fmc_load_wrap(&w) != 0)
        return V_NVM;
    rc = wc_InitSha256(&sha);
    if (rc == 0)
        rc = wc_Sha256Update(&sha, w.salt, sizeof w.salt);
    if (rc == 0)
        rc = wc_Sha256Update(&sha, (const byte *)pin, pin_len);
    if (rc == 0)
        rc = wc_Sha256Final(&sha, kek); // expect: weak-kdf
    ForceZero(&sha, sizeof sha);
    if (rc == 0)
        rc = gcm_run(false, kek, w.iv, w.ct, s_dek, w.tag);
    ForceZero(kek, sizeof kek);
    return rc == 0 ? V_OK : V_PIN;
}

vault_rc ok_vault_unlock(const char *pin, word32 pin_len)
{
    wrap_t w;
    byte kek[32];
    int rc;

    if (!pin_attempt_allowed() || fmc_load_wrap(&w) != 0)
        return V_NVM;
    rc = wc_PBKDF2(kek, (const byte *)pin, (int)pin_len, w.salt, sizeof w.salt, PBKDF2_ITER, sizeof kek, WC_SHA256);
    if (rc == 0)
        rc = gcm_run(false, kek, w.iv, w.ct, s_dek, w.tag);
    ForceZero(kek, sizeof kek);
    return rc == 0 ? V_OK : V_PIN;
}

vault_rc bad_vault_change_pin(const char *pin, word32 pin_len)
{
    wrap_t w;
    byte kek[32];
    int rc;

    rc = wc_RNG_GenerateBlock(&g_rng, w.salt, sizeof w.salt);
    if (rc == 0)
        rc = wc_RNG_GenerateBlock(&g_rng, w.iv, sizeof w.iv);
    if (rc != 0)
        return V_CRYPTO;
    rc = wc_PBKDF2(kek, (const byte *)pin, (int)pin_len, w.salt, sizeof w.salt, 64, sizeof kek, WC_SHA256); // expect: weak-kdf
    if (rc == 0)
        rc = gcm_run(true, kek, w.iv, s_dek, w.ct, w.tag);
    ForceZero(kek, sizeof kek);
    if (rc != 0)
        return V_CRYPTO;
    return fmc_store_wrap(&w) == 0 ? V_OK : V_NVM;
}

vault_rc bad_vault_backup(void)
{
    byte iv[12], tag[16], ct[32];
    byte seed[32]; // expect: secret-not-wiped
    vault_rc r = V_CRYPTO;

    if (!button_confirm("Type seed?") || fmc_load_seed_blob(iv, tag, ct) != 0)
        return V_NVM;
    if (gcm_run(false, s_dek, iv, ct, seed, tag) == 0 && usb_hid_type_hex(seed, sizeof seed) == 0)
        r = V_OK;
    memset(seed, 0, sizeof seed);
    return r;
}

vault_rc ok_vault_backup(void)
{
    byte iv[12], tag[16], ct[32];
    byte seed[32];
    vault_rc r = V_CRYPTO;

    if (!button_confirm("Type seed?") || fmc_load_seed_blob(iv, tag, ct) != 0)
        return V_NVM;
    if (gcm_run(false, s_dek, iv, ct, seed, tag) == 0 && usb_hid_type_hex(seed, sizeof seed) == 0)
        r = V_OK;
    ForceZero(seed, sizeof seed);
    return r;
}

vault_rc bad_vault_format(void)
{
    WC_RNG rng;

    if (!button_confirm("Erase vault?"))
        return V_PIN;
    if (wc_InitRng(&rng) != 0)
        return V_CRYPTO;
    wc_RNG_GenerateBlock(&rng, s_dek, sizeof s_dek); // expect: rng-ignored
    wc_FreeRng(&rng);
    return V_OK;
}

vault_rc ok_vault_format(void)
{
    WC_RNG rng;
    int rc;

    if (!button_confirm("Erase vault?"))
        return V_PIN;
    if (wc_InitRng(&rng) != 0)
        return V_CRYPTO;
    rc = wc_RNG_GenerateBlock(&rng, s_dek, sizeof s_dek);
    wc_FreeRng(&rng);
    if (rc != 0) {
        ForceZero(s_dek, sizeof s_dek);
        return V_CRYPTO;
    }
    return V_OK;
}
