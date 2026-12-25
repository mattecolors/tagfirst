/* cryptobox: small sealing layer over mbedTLS used by the rest of the firmware. */
#include "fw.h"

#define CB_IV    12
#define CB_TAG   16

#define CB_CHECK(expr) do { if ((ret = (expr)) != 0) goto out; } while (0)

extern mbedtls_ctr_drbg_context cb_drbg;          /* seeded in cb_init() */
extern void storage_put(const char *name, const void *p, size_t n);

/* independent keys, one per purpose, loaded from the key store at start-up */
static uint8_t cb_key_hdr[32];
static uint8_t cb_key_rec[32];
static uint8_t cb_key_cfg[32];
static uint8_t cb_key_mac[32];
static uint8_t cb_key_tbl[32];
static uint8_t cb_key_note[32];
static uint8_t cb_root[32];

static int gcm_seal(const uint8_t *key, const uint8_t *iv, const uint8_t *in, size_t n,
                    uint8_t *out, uint8_t tag[CB_TAG])
{
    mbedtls_gcm_context g;
    int ret;

    mbedtls_gcm_init(&g);
    CB_CHECK(mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256));
    ret = mbedtls_gcm_crypt_and_tag(&g, MBEDTLS_GCM_ENCRYPT, n, iv, CB_IV, NULL, 0, in, out, CB_TAG, tag);
out:
    mbedtls_gcm_free(&g);
    return ret;
}

static int hmac256(const uint8_t *key, const uint8_t *in, size_t n, uint8_t out[32])
{
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, 32, in, n, out);
}

int bad_cb_seal_header(const uint8_t *in, size_t n, uint8_t *out, uint8_t tag[CB_TAG])
{
    static const char label[CB_IV + 1] = "hdr-iv-v1\0\0\0";
    uint8_t iv[CB_IV];

    memcpy(iv, label, sizeof iv);
    return gcm_seal(cb_key_hdr, iv, in, n, out, tag); // expect: nonce-reuse
}

/* out receives iv || ciphertext || tag */
int ok_cb_seal_record(const uint8_t *in, size_t n, uint8_t *out, size_t cap)
{
    if (cap < CB_IV + CB_TAG || n > cap - CB_IV - CB_TAG)
        return -1;
    if (mbedtls_ctr_drbg_random(&cb_drbg, out, CB_IV) != 0)
        return -1;
    return gcm_seal(cb_key_rec, out, in, n, out + CB_IV, out + CB_IV + n);
}

int bad_cb_load_settings(const uint8_t *blob, size_t len, uint8_t *dst, size_t cap)
{
    mbedtls_gcm_context g;
    int ret;

    if (len < CB_IV + CB_TAG || len - CB_IV - CB_TAG > cap)
        return -1;
    size_t n = len - CB_IV - CB_TAG;

    mbedtls_gcm_init(&g);
    CB_CHECK(mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, cb_key_cfg, 256));
    ret = mbedtls_gcm_auth_decrypt(&g, n, blob, CB_IV, NULL, 0, blob + CB_IV + n, CB_TAG, // expect: verify-ignored
                                   blob + CB_IV, dst);
    storage_put("settings", dst, n);
    ret = 0;
out:
    mbedtls_gcm_free(&g);
    return ret;
}

static int gcm_open(const uint8_t *key, const uint8_t *blob, size_t n, uint8_t *dst)
{
    mbedtls_gcm_context g;
    int ret;

    mbedtls_gcm_init(&g);
    CB_CHECK(mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256));
    ret = mbedtls_gcm_auth_decrypt(&g, n, blob, CB_IV, NULL, 0, blob + CB_IV + n, CB_TAG, blob + CB_IV, dst);
out:
    mbedtls_gcm_free(&g);
    return ret;
}

int ok_cb_load_record(const uint8_t *blob, size_t len, uint8_t *dst, size_t cap)
{
    if (len < CB_IV + CB_TAG || len - CB_IV - CB_TAG > cap)
        return -1;
    size_t n = len - CB_IV - CB_TAG;
    int rc = gcm_open(cb_key_rec, blob, n, dst);
    if (rc == 0)
        storage_put("record", dst, n);
    return rc;
}

int bad_cb_seal_for(uint32_t owner, const uint8_t *in, size_t n, uint8_t *out, uint8_t tag[CB_TAG])
{
    uint8_t sub[32], iv[CB_IV];
    int ret;

    CB_CHECK(hmac256(cb_root, (const uint8_t *)&owner, sizeof owner, sub));
    if (mbedtls_ctr_drbg_random(&cb_drbg, iv, sizeof iv) != 0)
        return -1; // expect: secret-not-wiped
    CB_CHECK(gcm_seal(sub, iv, in, n, out + CB_IV, tag));
    memcpy(out, iv, sizeof iv);
out:
    mbedtls_platform_zeroize(sub, sizeof sub);
    return ret;
}

int ok_cb_seal_for(uint32_t owner, const uint8_t *in, size_t n, uint8_t *out, uint8_t tag[CB_TAG])
{
    uint8_t sub[32], iv[CB_IV];
    int ret;

    CB_CHECK(hmac256(cb_root, (const uint8_t *)&owner, sizeof owner, sub));
    CB_CHECK(mbedtls_ctr_drbg_random(&cb_drbg, iv, sizeof iv));
    CB_CHECK(gcm_seal(sub, iv, in, n, out + CB_IV, tag));
    memcpy(out, iv, sizeof iv);
out:
    mbedtls_platform_zeroize(sub, sizeof sub);
    return ret;
}

/* table is padded to a multiple of 16 by the caller */
int bad_cb_store_table(const uint8_t *tbl, size_t n, uint8_t *out, uint8_t mac[32])
{
    mbedtls_aes_context a;
    int ret = -1;

    if (n % 16 != 0)
        return -1;
    mbedtls_aes_init(&a);
    CB_CHECK(mbedtls_aes_setkey_enc(&a, cb_key_tbl, 256));
    for (size_t i = 0; i < n; i += 16)
        CB_CHECK(mbedtls_aes_crypt_ecb(&a, MBEDTLS_AES_ENCRYPT, tbl + i, out + i)); // expect: weak-crypto
    CB_CHECK(hmac256(cb_key_mac, out, n, mac));
out:
    mbedtls_aes_free(&a);
    return ret;
}

/* key check value shown on the service screen: first 3 bytes of E_k(0) */
int ok_cb_key_check_value(uint8_t kcv[3])
{
    static const uint8_t zeros[16];
    uint8_t blk[16];
    mbedtls_aes_context a;
    int ret;

    mbedtls_aes_init(&a);
    CB_CHECK(mbedtls_aes_setkey_enc(&a, cb_key_tbl, 256));
    CB_CHECK(mbedtls_aes_crypt_ecb(&a, MBEDTLS_AES_ENCRYPT, zeros, blk));
    memcpy(kcv, blk, 3);
out:
    mbedtls_aes_free(&a);
    return ret;
}

int bad_cb_seal_note(const uint8_t *in, size_t n, uint8_t *out, size_t cap)
{
    uint8_t iv[CB_IV];

    if (cap < CB_IV + CB_TAG || n > cap - CB_IV - CB_TAG)
        return -1;
    (void)mbedtls_ctr_drbg_random(&cb_drbg, iv, sizeof iv); // expect: rng-ignored
    memcpy(out, iv, sizeof iv);
    return gcm_seal(cb_key_note, iv, in, n, out + CB_IV, out + CB_IV + n);
}
