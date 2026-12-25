/* Shared typedefs and prototypes: vendor HALs and crypto libraries, trimmed to what the modules use. */
#ifndef FW_H
#define FW_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PACKED __attribute__((packed))
#define MIN(a, b) ((a) < (b) ? (a) : (b))

/* ---- wolfCrypt ---- */
typedef unsigned char byte;
typedef unsigned int word32;
typedef struct { word32 st[32]; } wc_Sha256;
typedef struct { word32 st[64]; } ecc_key;
typedef struct { word32 st[80]; } Aes;
typedef struct { void *drbg; byte status; } WC_RNG;
enum { WC_SHA256 = 6 };
#define INVALID_DEVID (-2)
int wc_InitSha256(wc_Sha256 *sha);
int wc_Sha256Update(wc_Sha256 *sha, const byte *data, word32 len);
int wc_Sha256Final(wc_Sha256 *sha, byte *hash);
int wc_Sha256Hash(const byte *data, word32 len, byte *hash);
int wc_ecc_init(ecc_key *key);
int wc_ecc_free(ecc_key *key);
int wc_ecc_import_x963(const byte *in, word32 inLen, ecc_key *key);
int wc_ecc_verify_hash(const byte *sig, word32 siglen, const byte *hash, word32 hashlen, int *res, ecc_key *key);
int wc_InitRng(WC_RNG *rng);
int wc_RNG_GenerateBlock(WC_RNG *rng, byte *b, word32 sz);
int wc_FreeRng(WC_RNG *rng);
int wc_PBKDF2(byte *output, const byte *passwd, int pLen, const byte *salt, int sLen, int iterations, int kLen,
              int typeH);
int wc_AesInit(Aes *aes, void *heap, int devId);
void wc_AesFree(Aes *aes);
int wc_AesGcmSetKey(Aes *aes, const byte *key, word32 len);
int wc_AesGcmEncrypt(Aes *aes, byte *out, const byte *in, word32 sz, const byte *iv, word32 ivSz, byte *authTag,
                     word32 authTagSz, const byte *authIn, word32 authInSz);
int wc_AesGcmDecrypt(Aes *aes, byte *out, const byte *in, word32 sz, const byte *iv, word32 ivSz,
                     const byte *authTag, word32 authTagSz, const byte *authIn, word32 authInSz);
void ForceZero(void *mem, word32 len);

/* ---- mbedTLS (2.x names carry _ret, 3.x names do not) ---- */
typedef struct { uint32_t st[72]; } mbedtls_aes_context;
typedef struct { uint32_t st[100]; } mbedtls_gcm_context;
typedef struct { uint32_t st[28]; } mbedtls_sha256_context;
typedef struct { const void *pk_info; void *pk_ctx; } mbedtls_pk_context;
typedef struct { uint32_t st[90]; } mbedtls_ctr_drbg_context;
typedef struct mbedtls_md_info_t mbedtls_md_info_t;
typedef enum { MBEDTLS_MD_NONE = 0, MBEDTLS_MD_MD5 = 3, MBEDTLS_MD_SHA1 = 4, MBEDTLS_MD_SHA256 = 6 } mbedtls_md_type_t;
typedef enum { MBEDTLS_CIPHER_ID_AES = 2 } mbedtls_cipher_id_t;
#define MBEDTLS_AES_ENCRYPT 1
void mbedtls_platform_zeroize(void *buf, size_t len);
int mbedtls_ct_memcmp(const void *a, const void *b, size_t n);
void mbedtls_aes_init(mbedtls_aes_context *ctx);
void mbedtls_aes_free(mbedtls_aes_context *ctx);
int mbedtls_aes_setkey_enc(mbedtls_aes_context *ctx, const unsigned char *key, unsigned int keybits);
int mbedtls_aes_crypt_cbc(mbedtls_aes_context *ctx, int mode, size_t length, unsigned char iv[16],
                          const unsigned char *input, unsigned char *output);
void mbedtls_gcm_init(mbedtls_gcm_context *ctx);
void mbedtls_gcm_free(mbedtls_gcm_context *ctx);
int mbedtls_gcm_setkey(mbedtls_gcm_context *ctx, mbedtls_cipher_id_t cipher, const unsigned char *key,
                       unsigned int keybits);
int mbedtls_gcm_auth_decrypt(mbedtls_gcm_context *ctx, size_t length, const unsigned char *iv, size_t iv_len,
                             const unsigned char *add, size_t add_len, const unsigned char *tag, size_t tag_len,
                             const unsigned char *input, unsigned char *output);
const mbedtls_md_info_t *mbedtls_md_info_from_type(mbedtls_md_type_t md_type);
int mbedtls_md_hmac(const mbedtls_md_info_t *md_info, const unsigned char *key, size_t keylen,
                    const unsigned char *input, size_t ilen, unsigned char *output);
int mbedtls_hkdf(const mbedtls_md_info_t *md, const unsigned char *salt, size_t salt_len, const unsigned char *ikm,
                 size_t ikm_len, const unsigned char *info, size_t info_len, unsigned char *okm, size_t okm_len);
void mbedtls_sha256_init(mbedtls_sha256_context *ctx);
void mbedtls_sha256_free(mbedtls_sha256_context *ctx);
int mbedtls_sha256_starts_ret(mbedtls_sha256_context *ctx, int is224);
int mbedtls_sha256_update_ret(mbedtls_sha256_context *ctx, const unsigned char *input, size_t ilen);
int mbedtls_sha256_finish_ret(mbedtls_sha256_context *ctx, unsigned char output[32]);
int mbedtls_sha256_ret(const unsigned char *input, size_t ilen, unsigned char output[32], int is224);
int mbedtls_sha256_starts(mbedtls_sha256_context *ctx, int is224);
int mbedtls_sha256_update(mbedtls_sha256_context *ctx, const unsigned char *input, size_t ilen);
int mbedtls_sha256_finish(mbedtls_sha256_context *ctx, unsigned char *output);
int mbedtls_sha256(const unsigned char *input, size_t ilen, unsigned char *output, int is224);
int mbedtls_sha1(const unsigned char *input, size_t ilen, unsigned char output[20]);
void mbedtls_pk_init(mbedtls_pk_context *ctx);
void mbedtls_pk_free(mbedtls_pk_context *ctx);
int mbedtls_pk_parse_public_key(mbedtls_pk_context *ctx, const unsigned char *key, size_t keylen);
int mbedtls_pk_verify(mbedtls_pk_context *ctx, mbedtls_md_type_t md_alg, const unsigned char *hash, size_t hash_len,
                      const unsigned char *sig, size_t sig_len);
int mbedtls_ctr_drbg_random(void *p_rng, unsigned char *output, size_t output_len);

/* ---- PSA Crypto ---- */
typedef int32_t psa_status_t;
typedef uint32_t psa_key_id_t, psa_algorithm_t, psa_key_usage_t;
typedef uint16_t psa_key_type_t, psa_key_derivation_step_t;
typedef struct { uint32_t st[8]; } psa_key_attributes_t;
typedef struct { uint32_t st[60]; } psa_key_derivation_operation_t;
#define PSA_SUCCESS ((psa_status_t)0)
#define PSA_KEY_ATTRIBUTES_INIT { { 0 } }
#define PSA_KEY_DERIVATION_OPERATION_INIT { { 0 } }
#define PSA_ALG_SHA_256 ((psa_algorithm_t)0x02000009)
#define PSA_ALG_GCM ((psa_algorithm_t)0x05500200)
#define PSA_ALG_HMAC(h) ((psa_algorithm_t)(0x03800000 | ((h) & 0xff)))
#define PSA_ALG_TRUNCATED_MAC(a, n) ((psa_algorithm_t)(((a) & ~0x003f0000u) | ((uint32_t)(n) << 16)))
#define PSA_ALG_ECDSA(h) ((psa_algorithm_t)(0x06000600 | ((h) & 0xff)))
#define PSA_ALG_HKDF(h) ((psa_algorithm_t)(0x08000100 | ((h) & 0xff)))
#define PSA_ALG_ECDH ((psa_algorithm_t)0x09020000)
#define PSA_ALG_KEY_AGREEMENT(ka, kdf) ((ka) | (kdf))
#define PSA_KEY_TYPE_AES ((psa_key_type_t)0x2400)
#define PSA_KEY_USAGE_DECRYPT 0x0200u
#define PSA_KEY_DERIVATION_INPUT_SECRET ((psa_key_derivation_step_t)0x0101)
#define PSA_KEY_DERIVATION_INPUT_SALT ((psa_key_derivation_step_t)0x0202)
#define PSA_KEY_DERIVATION_INPUT_INFO ((psa_key_derivation_step_t)0x0203)
psa_status_t psa_aead_encrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *nonce, size_t nonce_length,
                              const uint8_t *additional_data, size_t additional_data_length,
                              const uint8_t *plaintext, size_t plaintext_length, uint8_t *ciphertext,
                              size_t ciphertext_size, size_t *ciphertext_length);
psa_status_t psa_mac_verify(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input, size_t input_length,
                            const uint8_t *mac, size_t mac_length);
psa_status_t psa_verify_message(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input, size_t input_length,
                                const uint8_t *signature, size_t signature_length);
psa_status_t psa_import_key(const psa_key_attributes_t *attributes, const uint8_t *data, size_t data_length,
                            psa_key_id_t *key);
void psa_set_key_usage_flags(psa_key_attributes_t *attributes, psa_key_usage_t usage_flags);
void psa_set_key_algorithm(psa_key_attributes_t *attributes, psa_algorithm_t alg);
void psa_set_key_type(psa_key_attributes_t *attributes, psa_key_type_t type);
psa_status_t psa_key_derivation_setup(psa_key_derivation_operation_t *operation, psa_algorithm_t alg);
psa_status_t psa_key_derivation_input_bytes(psa_key_derivation_operation_t *operation,
                                            psa_key_derivation_step_t step, const uint8_t *data, size_t data_length);
psa_status_t psa_key_derivation_key_agreement(psa_key_derivation_operation_t *operation,
                                              psa_key_derivation_step_t step, psa_key_id_t private_key,
                                              const uint8_t *peer_key, size_t peer_key_length);
psa_status_t psa_key_derivation_output_bytes(psa_key_derivation_operation_t *operation, uint8_t *output,
                                             size_t output_length);
psa_status_t psa_key_derivation_abort(psa_key_derivation_operation_t *operation);

/* ---- TinyCrypt / micro-ecc ---- */
struct tc_sha256_state_struct { unsigned int iv[8]; uint64_t bits_hashed; uint8_t leftover[64]; size_t leftover_offset; };
typedef struct tc_sha256_state_struct *TCSha256State_t;
struct tc_hmac_state_struct { struct tc_sha256_state_struct hash_state; uint8_t key[128]; };
typedef struct tc_hmac_state_struct *TCHmacState_t;
#define TC_CRYPTO_SUCCESS 1
int tc_sha256_init(TCSha256State_t s);
int tc_sha256_update(TCSha256State_t s, const uint8_t *data, size_t datalen);
int tc_sha256_final(uint8_t *digest, TCSha256State_t s);
int tc_hmac_set_key(TCHmacState_t ctx, const uint8_t *key, unsigned int key_size);
int tc_hmac_init(TCHmacState_t ctx);
int tc_hmac_update(TCHmacState_t ctx, const void *data, unsigned int data_length);
int tc_hmac_final(uint8_t *tag, unsigned int taglen, TCHmacState_t ctx);
typedef const struct uECC_Curve_t *uECC_Curve;
uECC_Curve uECC_secp256r1(void);
int uECC_shared_secret(const uint8_t *public_key, const uint8_t *private_key, uint8_t *secret, uECC_Curve curve);
int uECC_valid_public_key(const uint8_t *public_key, uECC_Curve curve);
int uECC_verify(const uint8_t *public_key, const uint8_t *message_hash, unsigned hash_size, const uint8_t *signature,
                uECC_Curve curve);

/* ---- BearSSL ---- */
typedef struct br_block_ctr_class_ br_block_ctr_class;
typedef struct { const br_block_ctr_class *vtable; uint32_t skey[60]; unsigned num_rounds; } br_aes_ct_ctr_keys;
typedef void (*br_ghash)(void *y, const void *h, const void *data, size_t len);
typedef struct { uint32_t st[40]; } br_gcm_context;
typedef struct { uint32_t st[30]; } br_sha256_context;
typedef struct br_ec_impl_ br_ec_impl;
typedef struct { int curve; unsigned char *q; size_t qlen; } br_ec_public_key;
void br_aes_ct_ctr_init(br_aes_ct_ctr_keys *ctx, const void *key, size_t len);
void br_ghash_ctmul32(void *y, const void *h, const void *data, size_t len);
void br_gcm_init(br_gcm_context *ctx, const br_block_ctr_class **bctx, br_ghash gh);
void br_gcm_reset(br_gcm_context *ctx, const void *iv, size_t len);
void br_gcm_aad_inject(br_gcm_context *ctx, const void *data, size_t len);
void br_gcm_flip(br_gcm_context *ctx);
void br_gcm_run(br_gcm_context *ctx, int encrypt, void *data, size_t len);
uint32_t br_gcm_check_tag(br_gcm_context *ctx, const void *tag);
void br_sha256_init(br_sha256_context *ctx);
void br_sha256_update(br_sha256_context *ctx, const void *data, size_t len);
void br_sha256_out(const br_sha256_context *ctx, void *out);
const br_ec_impl *br_ec_get_default(void);
uint32_t br_ecdsa_i31_vrfy_raw(const br_ec_impl *impl, const void *hash, size_t hash_len, const br_ec_public_key *pk,
                               const void *sig, size_t sig_len);

/* ---- Monocypher 4 ---- */
void crypto_wipe(void *secret, size_t size);
void crypto_aead_lock(uint8_t *cipher_text, uint8_t mac[16], const uint8_t key[32], const uint8_t nonce[24],
                      const uint8_t *ad, size_t ad_size, const uint8_t *plain_text, size_t text_size);
void crypto_blake2b(uint8_t *hash, size_t hash_size, const uint8_t *message, size_t message_size);
void crypto_blake2b_keyed(uint8_t *hash, size_t hash_size, const uint8_t *key, size_t key_size,
                          const uint8_t *message, size_t message_size);
void crypto_x25519(uint8_t raw_shared_secret[32], const uint8_t your_secret_key[32],
                   const uint8_t their_public_key[32]);
int crypto_eddsa_check(const uint8_t signature[64], const uint8_t public_key[32], const uint8_t *message,
                       size_t message_size);

/* ---- libsodium ---- */
#define crypto_secretbox_NONCEBYTES 24U
#define crypto_secretbox_MACBYTES 16U
#define crypto_pwhash_SALTBYTES 16U
#define crypto_pwhash_OPSLIMIT_MODERATE 3ULL
#define crypto_pwhash_ALG_ARGON2ID13 2
int crypto_stream_xchacha20_xor(unsigned char *c, const unsigned char *m, unsigned long long mlen,
                                const unsigned char *n, const unsigned char *k);
int crypto_secretbox_open_easy(unsigned char *m, const unsigned char *c, unsigned long long clen,
                               const unsigned char *n, const unsigned char *k);
int crypto_sign_verify_detached(const unsigned char *sig, const unsigned char *m, unsigned long long mlen,
                                const unsigned char *pk);
int crypto_pwhash(unsigned char *const out, unsigned long long outlen, const char *const passwd,
                  unsigned long long passwdlen, const unsigned char *const salt, unsigned long long opslimit,
                  size_t memlimit, int alg);
void sodium_memzero(void *const pnt, const size_t len);

/* ---- STM32 HAL ---- */
typedef enum { HAL_OK = 0, HAL_ERROR, HAL_BUSY, HAL_TIMEOUT } HAL_StatusTypeDef;
typedef struct { void *Instance; } SPI_HandleTypeDef, UART_HandleTypeDef, RNG_HandleTypeDef, CRYP_HandleTypeDef;
typedef struct { uint32_t DataType, KeySize; uint32_t *pKey; uint32_t *pInitVect; uint32_t Algorithm; } CRYP_ConfigTypeDef;
#define FLASH_TYPEPROGRAM_DOUBLEWORD 0u
#define CRYP_BYTE_SWAP 4u
#define CRYP_KEYSIZE_128B 0u
#define CRYP_AES_ECB 0u
#define CRYP_AES_CTR 0x40u
HAL_StatusTypeDef HAL_SPI_Transmit(SPI_HandleTypeDef *hspi, uint8_t *pData, uint16_t Size, uint32_t Timeout);
HAL_StatusTypeDef HAL_SPI_Receive(SPI_HandleTypeDef *hspi, uint8_t *pData, uint16_t Size, uint32_t Timeout);
HAL_StatusTypeDef HAL_UART_Receive(UART_HandleTypeDef *huart, uint8_t *pData, uint16_t Size, uint32_t Timeout);
HAL_StatusTypeDef HAL_FLASH_Unlock(void);
HAL_StatusTypeDef HAL_FLASH_Lock(void);
HAL_StatusTypeDef HAL_FLASH_Program(uint32_t TypeProgram, uint32_t Address, uint64_t Data);
HAL_StatusTypeDef HAL_RNG_GenerateRandomNumber(RNG_HandleTypeDef *hrng, uint32_t *random32bit);
HAL_StatusTypeDef HAL_CRYP_SetConfig(CRYP_HandleTypeDef *hcryp, CRYP_ConfigTypeDef *pConf);
HAL_StatusTypeDef HAL_CRYP_Encrypt(CRYP_HandleTypeDef *hcryp, uint32_t *Input, uint16_t Size, uint32_t *Output,
                                   uint32_t Timeout);

/* ---- FatFs ---- */
typedef struct { uint32_t st[16]; } FIL;
typedef enum { FR_OK = 0, FR_DISK_ERR } FRESULT;
typedef unsigned int UINT;
FRESULT f_read(FIL *fp, void *buff, UINT btr, UINT *br);
FRESULT f_lseek(FIL *fp, uint32_t ofs);
#endif
