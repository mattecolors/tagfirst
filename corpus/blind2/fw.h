/* fw.h - shared typedefs and prototypes for the modules in this folder. */
#ifndef FW_H
#define FW_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PACKED __attribute__((packed))

/* ---- STM32 HAL ---------------------------------------------------------- */
typedef enum { HAL_OK = 0, HAL_ERROR, HAL_BUSY, HAL_TIMEOUT } HAL_StatusTypeDef;
typedef struct { void *Instance; uint32_t State; } RNG_HandleTypeDef;
typedef struct {
    uint32_t DataType, KeySize, Algorithm;
    uint32_t *pKey;
    uint32_t *pInitVect;
    uint32_t *Header;
    uint32_t HeaderSize;
    uint32_t DataWidthUnit;
} CRYP_ConfigTypeDef;
typedef struct { void *Instance; CRYP_ConfigTypeDef Init; } CRYP_HandleTypeDef;
#define CRYP_AES_CTR 0x00000040u
#define CRYP_AES_GCM 0x00000060u
#define CRYP_KEYSIZE_128B 0u
#define CRYP_DATATYPE_8B 2u
#define CRYP_DATAWIDTHUNIT_BYTE 1u
HAL_StatusTypeDef HAL_RNG_GenerateRandomNumber(RNG_HandleTypeDef *hrng, uint32_t *random32bit);
HAL_StatusTypeDef HAL_CRYP_SetConfig(CRYP_HandleTypeDef *hcryp, CRYP_ConfigTypeDef *pConf);
HAL_StatusTypeDef HAL_CRYP_Encrypt(CRYP_HandleTypeDef *hcryp, uint32_t *pInput, uint16_t Size, uint32_t *pOutput, uint32_t Timeout);
HAL_StatusTypeDef HAL_CRYP_Decrypt(CRYP_HandleTypeDef *hcryp, uint32_t *pInput, uint16_t Size, uint32_t *pOutput, uint32_t Timeout);
HAL_StatusTypeDef HAL_CRYPEx_AESGCM_GenerateAuthTAG(CRYP_HandleTypeDef *hcryp, uint32_t *pAuthTag, uint32_t Timeout);
uint32_t HAL_GetTick(void);
void HAL_Delay(uint32_t ms);
HAL_StatusTypeDef HAL_FLASH_Unlock(void);
HAL_StatusTypeDef HAL_FLASH_Lock(void);
HAL_StatusTypeDef HAL_FLASH_Program(uint32_t TypeProgram, uint32_t Address, uint64_t Data);
#define FLASH_TYPEPROGRAM_DOUBLEWORD 0u

/* ---- wolfCrypt ---------------------------------------------------------- */
typedef unsigned char byte;
typedef unsigned int word32;
typedef struct Aes { uint32_t opaque[80]; } Aes;
typedef struct WC_RNG { void *drbg; int status; } WC_RNG;
typedef struct ecc_key { uint32_t opaque[64]; } ecc_key;
typedef struct wc_Sha256 { uint32_t opaque[28]; } wc_Sha256;
typedef struct Hmac { uint32_t opaque[80]; } Hmac;
#define WC_SHA256 6
#define WC_SHA256_DIGEST_SIZE 32
#define INVALID_DEVID (-2)
int wc_AesInit(Aes *aes, void *heap, int devId);
int wc_AesGcmSetKey(Aes *aes, const byte *key, word32 len);
int wc_AesGcmEncrypt(Aes *aes, byte *out, const byte *in, word32 sz, const byte *iv, word32 ivSz,
                     byte *authTag, word32 authTagSz, const byte *authIn, word32 authInSz);
int wc_AesGcmDecrypt(Aes *aes, byte *out, const byte *in, word32 sz, const byte *iv, word32 ivSz,
                     const byte *authTag, word32 authTagSz, const byte *authIn, word32 authInSz);
void wc_AesFree(Aes *aes);
int wc_ecc_verify_hash(const byte *sig, word32 siglen, const byte *hash, word32 hashlen, int *res, ecc_key *key);
int wc_InitSha256(wc_Sha256 *sha);
int wc_Sha256Update(wc_Sha256 *sha, const byte *data, word32 len);
int wc_Sha256Final(wc_Sha256 *sha, byte *hash);
void wc_Sha256Free(wc_Sha256 *sha);
int wc_HmacInit(Hmac *hmac, void *heap, int devId);
int wc_HmacSetKey(Hmac *hmac, int type, const byte *key, word32 length);
int wc_HmacUpdate(Hmac *hmac, const byte *in, word32 sz);
int wc_HmacFinal(Hmac *hmac, byte *out);
void wc_HmacFree(Hmac *hmac);
int wc_PBKDF2(byte *output, const byte *passwd, int pLen, const byte *salt, int sLen, int iterations, int kLen, int typeH);
int wc_RNG_GenerateBlock(WC_RNG *rng, byte *b, word32 sz);
void wc_ForceZero(void *mem, size_t len);

/* ---- mbedTLS (2.28 and 3.x) --------------------------------------------- */
typedef struct { uint32_t opaque[70]; } mbedtls_aes_context;
typedef struct { uint32_t opaque[100]; } mbedtls_gcm_context;
typedef struct { uint32_t opaque[80]; } mbedtls_ctr_drbg_context;
typedef struct { uint32_t opaque[28]; } mbedtls_sha256_context;
typedef struct { const void *pk_info; void *pk_ctx; } mbedtls_pk_context;
typedef struct mbedtls_md_info_t mbedtls_md_info_t;
typedef struct { const mbedtls_md_info_t *md_info; void *md_ctx; void *hmac_ctx; } mbedtls_md_context_t;
typedef enum { MBEDTLS_MD_NONE = 0, MBEDTLS_MD_MD5 = 3, MBEDTLS_MD_SHA1 = 4, MBEDTLS_MD_SHA256 = 6 } mbedtls_md_type_t;
typedef enum { MBEDTLS_CIPHER_ID_NONE = 0, MBEDTLS_CIPHER_ID_AES = 2 } mbedtls_cipher_id_t;
#define MBEDTLS_AES_DECRYPT 0
#define MBEDTLS_AES_ENCRYPT 1
#define MBEDTLS_GCM_ENCRYPT 1
#define MBEDTLS_GCM_DECRYPT 0
int mbedtls_aes_crypt_ecb(mbedtls_aes_context *ctx, int mode, const unsigned char input[16], unsigned char output[16]);
int mbedtls_aes_crypt_cbc(mbedtls_aes_context *ctx, int mode, size_t length, unsigned char iv[16], const unsigned char *input, unsigned char *output);
void mbedtls_gcm_init(mbedtls_gcm_context *ctx);
void mbedtls_gcm_free(mbedtls_gcm_context *ctx);
int mbedtls_gcm_setkey(mbedtls_gcm_context *ctx, mbedtls_cipher_id_t cipher, const unsigned char *key, unsigned int keybits);
int mbedtls_gcm_auth_decrypt(mbedtls_gcm_context *ctx, size_t length, const unsigned char *iv, size_t iv_len,
                             const unsigned char *add, size_t add_len, const unsigned char *tag, size_t tag_len,
                             const unsigned char *input, unsigned char *output);
int mbedtls_ctr_drbg_random(void *p_rng, unsigned char *output, size_t output_len);
const mbedtls_md_info_t *mbedtls_md_info_from_type(mbedtls_md_type_t md_type);
int mbedtls_md_hmac(const mbedtls_md_info_t *md_info, const unsigned char *key, size_t keylen,
                    const unsigned char *input, size_t ilen, unsigned char *output);
void mbedtls_md_init(mbedtls_md_context_t *ctx);
void mbedtls_md_free(mbedtls_md_context_t *ctx);
int mbedtls_md_setup(mbedtls_md_context_t *ctx, const mbedtls_md_info_t *md_info, int hmac);
int mbedtls_pkcs5_pbkdf2_hmac(mbedtls_md_context_t *ctx, const unsigned char *password, size_t plen,
                              const unsigned char *salt, size_t slen, unsigned int iteration_count,
                              uint32_t key_length, unsigned char *output);
void mbedtls_sha256_init(mbedtls_sha256_context *ctx);
void mbedtls_sha256_free(mbedtls_sha256_context *ctx);
int mbedtls_sha256_starts_ret(mbedtls_sha256_context *ctx, int is224);
int mbedtls_sha256_update_ret(mbedtls_sha256_context *ctx, const unsigned char *input, size_t ilen);
int mbedtls_sha256_finish_ret(mbedtls_sha256_context *ctx, unsigned char output[32]);
int mbedtls_sha256_ret(const unsigned char *input, size_t ilen, unsigned char output[32], int is224);
int mbedtls_sha256_starts(mbedtls_sha256_context *ctx, int is224);
int mbedtls_sha256_update(mbedtls_sha256_context *ctx, const unsigned char *input, size_t ilen);
int mbedtls_sha256_finish(mbedtls_sha256_context *ctx, unsigned char *output);
int mbedtls_sha1_ret(const unsigned char *input, size_t ilen, unsigned char output[20]);
int mbedtls_pk_verify(mbedtls_pk_context *ctx, mbedtls_md_type_t md_alg, const unsigned char *hash, size_t hash_len,
                      const unsigned char *sig, size_t sig_len);
void mbedtls_platform_zeroize(void *buf, size_t len);

/* ---- PSA Crypto --------------------------------------------------------- */
typedef int32_t psa_status_t;
typedef uint32_t psa_key_id_t;
typedef uint32_t psa_algorithm_t;
typedef uint32_t psa_key_usage_t;
typedef uint16_t psa_key_type_t;
typedef struct { uint32_t opaque[8]; } psa_key_attributes_t;
typedef struct { uint32_t opaque[64]; } psa_hash_operation_t;
typedef struct { uint32_t opaque[80]; } psa_key_derivation_operation_t;
typedef uint16_t psa_key_derivation_step_t;
#define PSA_SUCCESS ((psa_status_t)0)
#define PSA_KEY_ATTRIBUTES_INIT { { 0 } }
#define PSA_HASH_OPERATION_INIT { { 0 } }
#define PSA_KEY_DERIVATION_OPERATION_INIT { { 0 } }
#define PSA_ALG_GCM ((psa_algorithm_t)0x05500200)
#define PSA_ALG_SHA_256 ((psa_algorithm_t)0x02000009)
#define PSA_ALG_HMAC(h) ((psa_algorithm_t)(0x03800000u | ((h) & 0xffu)))
#define PSA_ALG_HKDF(h) ((psa_algorithm_t)(0x08000100u | ((h) & 0xffu)))
#define PSA_ALG_ECDSA(h) ((psa_algorithm_t)(0x06000600u | ((h) & 0xffu)))
#define PSA_KEY_TYPE_AES ((psa_key_type_t)0x2400)
#define PSA_KEY_TYPE_HMAC ((psa_key_type_t)0x1100)
#define PSA_KEY_USAGE_ENCRYPT 0x00000100u
#define PSA_KEY_USAGE_DECRYPT 0x00000200u
#define PSA_KEY_USAGE_VERIFY_MESSAGE 0x00000800u
#define PSA_KEY_DERIVATION_INPUT_SECRET 0x0101
#define PSA_KEY_DERIVATION_INPUT_SALT 0x0202
#define PSA_KEY_DERIVATION_INPUT_INFO 0x0203
psa_status_t psa_generate_random(uint8_t *output, size_t output_size);
psa_status_t psa_aead_encrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *nonce, size_t nonce_length,
                              const uint8_t *additional_data, size_t additional_data_length,
                              const uint8_t *plaintext, size_t plaintext_length,
                              uint8_t *ciphertext, size_t ciphertext_size, size_t *ciphertext_length);
psa_status_t psa_mac_verify(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input, size_t input_length,
                            const uint8_t *mac, size_t mac_length);
psa_status_t psa_hash_setup(psa_hash_operation_t *operation, psa_algorithm_t alg);
psa_status_t psa_hash_update(psa_hash_operation_t *operation, const uint8_t *input, size_t input_length);
psa_status_t psa_hash_finish(psa_hash_operation_t *operation, uint8_t *hash, size_t hash_size, size_t *hash_length);
psa_status_t psa_hash_abort(psa_hash_operation_t *operation);
psa_status_t psa_verify_hash(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *hash, size_t hash_length,
                             const uint8_t *signature, size_t signature_length);
psa_status_t psa_key_derivation_setup(psa_key_derivation_operation_t *operation, psa_algorithm_t alg);
psa_status_t psa_key_derivation_input_key(psa_key_derivation_operation_t *operation, psa_key_derivation_step_t step, psa_key_id_t key);
psa_status_t psa_key_derivation_input_bytes(psa_key_derivation_operation_t *operation, psa_key_derivation_step_t step, const uint8_t *data, size_t data_length);
psa_status_t psa_key_derivation_output_bytes(psa_key_derivation_operation_t *operation, uint8_t *output, size_t output_length);
psa_status_t psa_key_derivation_abort(psa_key_derivation_operation_t *operation);
void psa_set_key_type(psa_key_attributes_t *attributes, psa_key_type_t type);
void psa_set_key_bits(psa_key_attributes_t *attributes, size_t bits);
void psa_set_key_algorithm(psa_key_attributes_t *attributes, psa_algorithm_t alg);
void psa_set_key_usage_flags(psa_key_attributes_t *attributes, psa_key_usage_t usage_flags);
psa_status_t psa_import_key(const psa_key_attributes_t *attributes, const uint8_t *data, size_t data_length, psa_key_id_t *key);
psa_status_t psa_destroy_key(psa_key_id_t key);

/* ---- TinyCrypt / micro-ecc ---------------------------------------------- */
#define TC_CRYPTO_SUCCESS 1
#define TC_CRYPTO_FAIL 0
#define TC_AES_KEY_SIZE 16
#define TC_SHA256_DIGEST_SIZE 32
struct tc_aes_key_sched_struct { unsigned int words[44]; };
typedef struct tc_aes_key_sched_struct *TCAesKeySched_t;
struct tc_ccm_mode_struct { TCAesKeySched_t sched; uint8_t *nonce; unsigned int mlen; };
typedef struct tc_ccm_mode_struct *TCCcmMode_t;
struct tc_sha256_state_struct { unsigned int iv[8]; uint64_t bits_hashed; uint8_t leftover[64]; size_t leftover_offset; };
typedef struct tc_sha256_state_struct *TCSha256State_t;
struct tc_hmac_state_struct { struct tc_sha256_state_struct hash_state; uint8_t key[128]; };
typedef struct tc_hmac_state_struct *TCHmacState_t;
struct tc_cmac_struct { uint8_t iv[16], K1[16], K2[16], leftover[16]; unsigned int keyid, leftover_offset; TCAesKeySched_t sched; uint64_t countdown; };
typedef struct tc_cmac_struct *TCCmacState_t;
int tc_aes128_set_encrypt_key(TCAesKeySched_t s, const uint8_t *k);
int tc_ccm_config(TCCcmMode_t c, TCAesKeySched_t sched, uint8_t *nonce, unsigned int nlen, unsigned int mlen);
int tc_ccm_decryption_verification(uint8_t *out, unsigned int olen, const uint8_t *associated_data, unsigned int alen,
                                   const uint8_t *payload, unsigned int plen, TCCcmMode_t c);
int tc_sha256_init(TCSha256State_t s);
int tc_sha256_update(TCSha256State_t s, const uint8_t *data, size_t datalen);
int tc_sha256_final(uint8_t *digest, TCSha256State_t s);
int tc_hmac_set_key(TCHmacState_t ctx, const uint8_t *key, unsigned int key_size);
int tc_hmac_init(TCHmacState_t ctx);
int tc_hmac_update(TCHmacState_t ctx, const void *data, unsigned int data_length);
int tc_hmac_final(uint8_t *tag, unsigned int taglen, TCHmacState_t ctx);
int tc_cmac_setup(TCCmacState_t s, const uint8_t *key, TCAesKeySched_t sched);
int tc_cmac_init(TCCmacState_t s);
int tc_cmac_update(TCCmacState_t s, const uint8_t *data, size_t dlen);
int tc_cmac_final(uint8_t *tag, TCCmacState_t s);
int _compare(const uint8_t *a, const uint8_t *b, size_t size);
typedef const struct uECC_Curve_t *uECC_Curve;
uECC_Curve uECC_secp256r1(void);
int uECC_verify(const uint8_t *public_key, const uint8_t *message_hash, unsigned hash_size, const uint8_t *signature, uECC_Curve curve);

/* ---- BearSSL ------------------------------------------------------------ */
typedef struct br_hash_class_ br_hash_class;
typedef struct br_block_ctr_class_ br_block_ctr_class;
extern const br_hash_class br_sha256_vtable;
typedef struct { const br_block_ctr_class *vtable; uint32_t skey[60]; unsigned num_rounds; } br_aes_ct_ctr_keys;
typedef void (*br_ghash)(void *y, const void *h, const void *data, size_t len);
typedef struct { const void *vtable; const br_block_ctr_class **bctx; br_ghash gh; unsigned char h[16], j0_1[12], buf[16], y[16]; uint32_t j0_2, jc; uint64_t count_aad, count_ctr; } br_gcm_context;
typedef struct { const br_hash_class *dig_vtable; unsigned char ksi[64], kso[64]; } br_hmac_key_context;
typedef struct { uint32_t dig[40]; unsigned char kso[64]; size_t out_len; } br_hmac_context;
typedef struct { uint32_t u[80]; unsigned char buf[64]; size_t ptr, dig_len; unsigned chunk_num; } br_hkdf_context;
void br_ghash_ctmul32(void *y, const void *h, const void *data, size_t len);
void br_aes_ct_ctr_init(br_aes_ct_ctr_keys *ctx, const void *key, size_t len);
void br_gcm_init(br_gcm_context *ctx, const br_block_ctr_class **bctx, br_ghash gh);
void br_gcm_reset(br_gcm_context *ctx, const void *iv, size_t len);
void br_gcm_aad_inject(br_gcm_context *ctx, const void *data, size_t len);
void br_gcm_flip(br_gcm_context *ctx);
void br_gcm_run(br_gcm_context *ctx, int encrypt, void *data, size_t len);
uint32_t br_gcm_check_tag(br_gcm_context *ctx, const void *tag);
void br_hmac_key_init(br_hmac_key_context *kc, const br_hash_class *digest_vtable, const void *key, size_t key_len);
void br_hmac_init(br_hmac_context *ctx, const br_hmac_key_context *kc, size_t out_len);
void br_hmac_update(br_hmac_context *ctx, const void *data, size_t len);
size_t br_hmac_out(const br_hmac_context *ctx, void *out);
void br_hkdf_init(br_hkdf_context *hc, const br_hash_class *digest_vtable, const void *salt, size_t salt_len);
void br_hkdf_inject(br_hkdf_context *hc, const void *ikm, size_t ikm_len);
void br_hkdf_flip(br_hkdf_context *hc);
size_t br_hkdf_produce(br_hkdf_context *hc, const void *info, size_t info_len, void *out, size_t out_len);

/* ---- Monocypher 4 ------------------------------------------------------- */
typedef struct { uint64_t hash[8], input_offset[2], input[16]; size_t input_idx, hash_size; } crypto_blake2b_ctx;
void crypto_aead_lock(uint8_t *cipher_text, uint8_t mac[16], const uint8_t key[32], const uint8_t nonce[24],
                      const uint8_t *ad, size_t ad_size, const uint8_t *plain_text, size_t text_size);
void crypto_blake2b_init(crypto_blake2b_ctx *ctx, size_t hash_size);
void crypto_blake2b_update(crypto_blake2b_ctx *ctx, const uint8_t *message, size_t message_size);
void crypto_blake2b_final(crypto_blake2b_ctx *ctx, uint8_t *hash);
int crypto_eddsa_check(const uint8_t signature[64], const uint8_t public_key[32], const uint8_t *message, size_t message_size);
void crypto_x25519_public_key(uint8_t public_key[32], const uint8_t secret_key[32]);
void crypto_wipe(void *secret, size_t size);

/* ---- libsodium ---------------------------------------------------------- */
#define crypto_secretbox_KEYBYTES 32U
#define crypto_secretbox_NONCEBYTES 24U
#define crypto_secretbox_MACBYTES 16U
#define crypto_pwhash_SALTBYTES 16U
#define crypto_pwhash_OPSLIMIT_INTERACTIVE 2ULL
#define crypto_pwhash_MEMLIMIT_INTERACTIVE 67108864U
#define crypto_pwhash_ALG_DEFAULT 2
#define crypto_auth_BYTES 32U
#define crypto_auth_KEYBYTES 32U
int crypto_secretbox_easy(unsigned char *c, const unsigned char *m, unsigned long long mlen, const unsigned char *n, const unsigned char *k);
int crypto_secretbox_open_easy(unsigned char *m, const unsigned char *c, unsigned long long clen, const unsigned char *n, const unsigned char *k);
int crypto_pwhash(unsigned char *out, unsigned long long outlen, const char *passwd, unsigned long long passwdlen,
                  const unsigned char *salt, unsigned long long opslimit, size_t memlimit, int alg);
int crypto_auth(unsigned char *out, const unsigned char *in, unsigned long long inlen, const unsigned char *k);
void randombytes_buf(void *buf, size_t size);
void sodium_memzero(void *pnt, size_t len);
char *sodium_bin2hex(char *hex, size_t hex_maxlen, const unsigned char *bin, size_t bin_len);

/* ---- Zephyr ------------------------------------------------------------- */
struct flash_area { uint8_t fa_id; uint32_t fa_off; size_t fa_size; };
int flash_area_open(uint8_t id, const struct flash_area **fa);
int flash_area_read(const struct flash_area *fa, uint32_t off, void *dst, size_t len);
void flash_area_close(const struct flash_area *fa);
int boot_request_upgrade(int permanent);
#define BOOT_UPGRADE_TEST 0
int sys_csrand_get(void *dst, size_t len);
uint32_t k_cycle_get_32(void);
uint32_t k_uptime_get_32(void);
void printk(const char *fmt, ...);
void log_hexdump(const void *data, size_t len, const char *str);
#define LOG_INF(...) printk(__VA_ARGS__)
#define LOG_WRN(...) printk(__VA_ARGS__)
#define LOG_ERR(...) printk(__VA_ARGS__)
#define LOG_HEXDUMP_DBG(data, len, str) log_hexdump((data), (len), (str))
#define EINVAL 22
#define EACCES 13
#define EIO 5
#define EMSGSIZE 122
typedef struct { uint32_t DEVICEID[2]; uint32_t DEVICEADDR[2]; } NRF_FICR_Type;
#define NRF_FICR ((const NRF_FICR_Type *)0x10000060u)

/* ---- FreeRTOS ----------------------------------------------------------- */
void *pvPortMalloc(size_t size);
void vPortFree(void *p);
typedef void *SemaphoreHandle_t;
int xSemaphoreTake(SemaphoreHandle_t s, uint32_t ticks);
int xSemaphoreGive(SemaphoreHandle_t s);
#define pdTRUE 1
#define pdMS_TO_TICKS(ms) (ms)

/* ---- ESP-IDF ------------------------------------------------------------ */
typedef int esp_err_t;
#define ESP_OK 0
#define ESP_FAIL (-1)
#define ESP_ERR_INVALID_SIZE 0x104
#define ESP_ERR_INVALID_CRC 0x109
#define ESP_ERR_INVALID_VERSION 0x10A
typedef uint32_t esp_ota_handle_t;
typedef struct { uint32_t address, size; char label[17]; } esp_partition_t;
typedef struct { uint32_t magic_word, secure_version; char version[32]; } esp_app_desc_t;
typedef struct esp_http_client *esp_http_client_handle_t;
typedef enum { ESP_LOG_NONE, ESP_LOG_ERROR, ESP_LOG_WARN, ESP_LOG_INFO, ESP_LOG_DEBUG } esp_log_level_t;
typedef struct { uint8_t ssid[32]; uint8_t password[64]; uint8_t channel; int authmode; } wifi_sta_config_t;
typedef union { wifi_sta_config_t sta; } wifi_config_t;
#define WIFI_IF_STA 0
#define OTA_SIZE_UNKNOWN 0xffffffffu
const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t *start_from);
esp_err_t esp_ota_begin(const esp_partition_t *partition, size_t image_size, esp_ota_handle_t *out_handle);
esp_err_t esp_ota_write(esp_ota_handle_t handle, const void *data, size_t size);
esp_err_t esp_ota_end(esp_ota_handle_t handle);
esp_err_t esp_ota_abort(esp_ota_handle_t handle);
esp_err_t esp_ota_set_boot_partition(const esp_partition_t *partition);
esp_err_t esp_ota_get_partition_description(const esp_partition_t *partition, esp_app_desc_t *app_desc);
uint32_t esp_efuse_read_secure_version(void);
int esp_http_client_read(esp_http_client_handle_t client, char *buffer, int len);
esp_err_t esp_wifi_set_config(int interface, wifi_config_t *conf);
esp_err_t esp_wifi_connect(void);
void esp_log_write(esp_log_level_t level, const char *tag, const char *format, ...);
void esp_restart(void);
#define ESP_LOGI(tag, ...) esp_log_write(ESP_LOG_INFO, tag, __VA_ARGS__)
#define ESP_LOGE(tag, ...) esp_log_write(ESP_LOG_ERROR, tag, __VA_ARGS__)

/* ---- RP2040 pico-sdk / CryptoAuthLib ------------------------------------ */
#define XIP_BASE 0x10000000u
#define FLASH_PAGE_SIZE 256u
#define FLASH_SECTOR_SIZE 4096u
void flash_range_erase(uint32_t flash_offs, size_t count);
void flash_range_program(uint32_t flash_offs, const uint8_t *data, size_t count);
uint32_t save_and_disable_interrupts(void);
void restore_interrupts(uint32_t status);
uint32_t time_us_32(void);
typedef int ATCA_STATUS;
#define ATCA_SUCCESS 0
ATCA_STATUS atcab_random(uint8_t *rand_out);

/* ---- ThreadX ------------------------------------------------------------ */
typedef unsigned int UINT;
typedef unsigned long ULONG;
#define TX_SUCCESS 0x00u

/* ---- NXP S32K SDK ------------------------------------------------------- */
typedef enum { STATUS_SUCCESS = 0, STATUS_ERROR = 1, STATUS_BUSY = 2 } status_t;
typedef struct { uint32_t PFlashBase, PFlashSize; } flash_ssd_config_t;
typedef enum { CSEC_BOOT_MAC_KEY = 2, CSEC_KEY_1 = 4, CSEC_KEY_2 = 5 } csec_key_id_t;
typedef struct { volatile uint32_t CSR, PSR, CMR, CNR; } LPTMR_Type;
#define LPTMR0 ((LPTMR_Type *)0x40040000u)
status_t FLASH_DRV_Program(const flash_ssd_config_t *pSSDConfig, uint32_t dest, uint32_t size, const uint8_t *pData);
status_t FLASH_DRV_EraseSector(const flash_ssd_config_t *pSSDConfig, uint32_t dest, uint32_t size);
status_t CSEC_DRV_GenerateRND(uint8_t *rnd);
status_t CSEC_DRV_VerifyMAC(csec_key_id_t keyId, const uint8_t *msg, uint32_t msgLen, const uint8_t *mac,
                            uint16_t macLen, bool *verifStatus, uint32_t timeout);

/* ---- TI MSP432 driverlib ------------------------------------------------ */
bool FlashCtl_eraseSector(uint32_t addr);
bool FlashCtl_programMemory(void *src, void *dest, uint32_t length);

/* ---- Renesas FSP / FatFs ------------------------------------------------ */
typedef int fsp_err_t;
#define FSP_SUCCESS 0
typedef void flash_ctrl_t;
fsp_err_t R_FLASH_HP_Erase(flash_ctrl_t *p_api_ctrl, uint32_t address, uint32_t num_blocks);
fsp_err_t R_FLASH_HP_Write(flash_ctrl_t *p_api_ctrl, uint32_t src_address, uint32_t flash_address, uint32_t num_bytes);
typedef struct { uint32_t opaque[140]; } FIL;
typedef enum { FR_OK = 0, FR_DISK_ERR, FR_INT_ERR } FRESULT;
typedef uint32_t FSIZE_t;
typedef char TCHAR;
#define FA_READ 0x01
FRESULT f_open(FIL *fp, const TCHAR *path, uint8_t mode);
FRESULT f_close(FIL *fp);
FRESULT f_read(FIL *fp, void *buff, UINT btr, UINT *br);
FRESULT f_lseek(FIL *fp, FSIZE_t ofs);

#endif /* FW_H */
