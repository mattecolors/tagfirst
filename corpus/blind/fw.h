/* Stub declarations so the sources can be syntax-checked on a host. */
#ifndef FW_H
#define FW_H
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

typedef uint8_t byte;
typedef uint32_t word32;
#define OPQ(T) typedef struct { uint64_t opaque[64]; } T

/* ---- bare metal ---- */
typedef struct { volatile uint32_t SR, DR, BRR, CR1; } usart_regs_t;
#define USART1 ((usart_regs_t *)0x40011000u)
#define USART_SR_RXNE (1u << 5)
#define USART_SR_TXE  (1u << 7)
typedef struct { volatile uint32_t KEYR, SR, CR; } flash_regs_t;
#define FLASH ((flash_regs_t *)0x40023C00u)
#define FLASH_SR_BSY (1u << 16)
#define FLASH_CR_PG  (1u << 0)
#define FLASH_CR_SER (1u << 1)
#define FLASH_CR_STRT (1u << 16)
#define FLASH_CR_LOCK (1u << 31)

/* ---- STM32 HAL ---- */
typedef enum { HAL_OK = 0, HAL_ERROR, HAL_BUSY, HAL_TIMEOUT } HAL_StatusTypeDef;
OPQ(UART_HandleTypeDef);
OPQ(RNG_HandleTypeDef);
HAL_StatusTypeDef HAL_UART_Receive(UART_HandleTypeDef *h, uint8_t *d, uint16_t n, uint32_t to);
HAL_StatusTypeDef HAL_UART_Transmit(UART_HandleTypeDef *h, const uint8_t *d, uint16_t n, uint32_t to);
HAL_StatusTypeDef HAL_RNG_GenerateRandomNumber(RNG_HandleTypeDef *h, uint32_t *r);
uint32_t HAL_GetTick(void);

/* ---- ESP-IDF ---- */
typedef int esp_err_t;
#define ESP_OK 0
#define ESP_FAIL (-1)
#define ESP_ERR_INVALID_SIZE 0x104
#define ESP_ERR_INVALID_VERSION 0x10A
#define ESP_ERR_INVALID_CRC 0x109
#define ESP_ERR_NVS_NOT_FOUND 0x1102
typedef struct { uint32_t address, size; char label[17]; } esp_partition_t;
typedef enum { ESP_PARTITION_TYPE_APP = 0, ESP_PARTITION_TYPE_DATA = 1 } esp_partition_type_t;
typedef enum { ESP_PARTITION_SUBTYPE_APP_FACTORY = 0 } esp_partition_subtype_t;
const esp_partition_t *esp_partition_find_first(esp_partition_type_t t, esp_partition_subtype_t s, const char *label);
esp_err_t esp_partition_erase_range(const esp_partition_t *p, size_t off, size_t n);
esp_err_t esp_partition_write(const esp_partition_t *p, size_t off, const void *src, size_t n);
esp_err_t esp_partition_read(const esp_partition_t *p, size_t off, void *dst, size_t n);
const void *esp_partition_map_ptr(const esp_partition_t *p);
void esp_restart(void);
typedef uint32_t nvs_handle_t;
esp_err_t nvs_get_u32(nvs_handle_t h, const char *k, uint32_t *v);
esp_err_t nvs_set_u32(nvs_handle_t h, const char *k, uint32_t v);
esp_err_t nvs_get_blob(nvs_handle_t h, const char *k, void *out, size_t *len);
esp_err_t nvs_commit(nvs_handle_t h);
typedef int uart_port_t;
typedef uint32_t TickType_t;
#define UART_NUM_1 1
#define pdMS_TO_TICKS(ms) ((TickType_t)(ms))
int uart_read_bytes(uart_port_t port, void *buf, uint32_t length, TickType_t ticks);
#define ESP_LOGI(tag, fmt, ...) esp_log_write(3, tag, fmt, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) esp_log_write(2, tag, fmt, ##__VA_ARGS__)
#define ESP_LOGE(tag, fmt, ...) esp_log_write(1, tag, fmt, ##__VA_ARGS__)
void esp_log_write(int level, const char *tag, const char *fmt, ...);
#define ESP_LOG_BUFFER_HEX(tag, buf, len) esp_log_buffer_hex(tag, buf, len)
void esp_log_buffer_hex(const char *tag, const void *buf, uint16_t len);

/* ---- Zephyr ---- */
struct bt_conn;
struct bt_gatt_attr { const void *uuid; void *user_data; };
#define BT_GATT_ERR(e) (-(ssize_t)(e))
#define BT_ATT_ERR_INVALID_OFFSET 0x07
#define BT_ATT_ERR_INVALID_ATTRIBUTE_LEN 0x0d
#define BT_ATT_ERR_AUTHENTICATION 0x05
#define BT_ATT_ERR_UNLIKELY 0x0e
int bt_gatt_notify(struct bt_conn *c, const struct bt_gatt_attr *a, const void *d, uint16_t n);
struct nvs_fs { int opaque; };
ssize_t nvs_read(struct nvs_fs *fs, uint16_t id, void *data, size_t len);
ssize_t nvs_write(struct nvs_fs *fs, uint16_t id, const void *data, size_t len);
void printk(const char *fmt, ...);
#define LOG_INF(...) printk(__VA_ARGS__)
#define LOG_WRN(...) printk(__VA_ARGS__)

/* ---- Maxim MXC ---- */
OPQ(mxc_uart_regs_t);
extern mxc_uart_regs_t mxc_uart0;
#define MXC_UART0 (&mxc_uart0)
#define E_NO_ERROR 0
int MXC_UART_ReadCharacter(mxc_uart_regs_t *u);
int MXC_UART_WriteCharacter(mxc_uart_regs_t *u, uint8_t c);
int MXC_FLC_PageErase(uint32_t address);
int MXC_FLC_Write(uint32_t address, uint32_t length, uint32_t *buffer);
void MXC_FLC_Read(int address, void *buffer, int len);
int MXC_TRNG_Init(void);
int MXC_TRNG_Random(uint8_t *data, uint32_t len);

/* ---- TI MSPM0 ---- */
OPQ(UART_Regs);
OPQ(FLASHCTL_Regs);
extern UART_Regs ti_uart0;
extern FLASHCTL_Regs ti_flashctl;
#define UART_0_INST (&ti_uart0)
#define FLASHCTL (&ti_flashctl)
uint8_t DL_UART_Main_receiveDataBlocking(UART_Regs *u);
void DL_UART_Main_transmitDataBlocking(UART_Regs *u, uint8_t d);
typedef enum { DL_FLASHCTL_COMMAND_STATUS_PASSED = 1, DL_FLASHCTL_COMMAND_STATUS_FAILED = 2 } DL_FLASHCTL_COMMAND_STATUS;
typedef enum { DL_FLASHCTL_COMMAND_SIZE_SECTOR = 1 } DL_FLASHCTL_COMMAND_SIZE;
void DL_FlashCTL_unprotectSector(FLASHCTL_Regs *f, uint32_t addr, uint32_t region);
#define DL_FLASHCTL_REGION_SELECT_MAIN 1
DL_FLASHCTL_COMMAND_STATUS DL_FlashCTL_eraseMemoryFromRAM(FLASHCTL_Regs *f, uint32_t addr, DL_FLASHCTL_COMMAND_SIZE size);
DL_FLASHCTL_COMMAND_STATUS DL_FlashCTL_programMemoryFromRAM64WithECCGenerated(FLASHCTL_Regs *f, uint32_t addr, uint32_t *data);

/* ---- wolfCrypt ---- */
OPQ(Aes); OPQ(Hmac); OPQ(WC_RNG); OPQ(wc_Sha256); OPQ(ecc_key); OPQ(ed25519_key);
#define INVALID_DEVID (-2)
#define AES_ENCRYPTION 0
#define WC_SHA256 6
#define WC_SHA256_DIGEST_SIZE 32
int wc_AesInit(Aes *a, void *heap, int devId);
int wc_AesGcmSetKey(Aes *a, const byte *key, word32 len);
int wc_AesGcmEncrypt(Aes *a, byte *out, const byte *in, word32 sz, const byte *iv, word32 ivSz,
                     byte *authTag, word32 authTagSz, const byte *authIn, word32 authInSz);
int wc_AesGcmDecrypt(Aes *a, byte *out, const byte *in, word32 sz, const byte *iv, word32 ivSz,
                     const byte *authTag, word32 authTagSz, const byte *authIn, word32 authInSz);
void wc_AesFree(Aes *a);
int wc_InitSha256(wc_Sha256 *s);
int wc_Sha256Update(wc_Sha256 *s, const byte *d, word32 n);
int wc_Sha256Final(wc_Sha256 *s, byte *out);
void wc_Sha256Free(wc_Sha256 *s);
int wc_HmacInit(Hmac *h, void *heap, int devId);
int wc_HmacSetKey(Hmac *h, int type, const byte *key, word32 keySz);
int wc_HmacUpdate(Hmac *h, const byte *in, word32 sz);
int wc_HmacFinal(Hmac *h, byte *out);
void wc_HmacFree(Hmac *h);
int wc_PBKDF2(byte *output, const byte *passwd, int pLen, const byte *salt, int sLen,
              int iterations, int kLen, int typeH);
int wc_ecc_init(ecc_key *k);
int wc_ecc_import_x963(const byte *in, word32 inLen, ecc_key *k);
int wc_ecc_verify_hash(const byte *sig, word32 siglen, const byte *hash, word32 hashlen, int *res, ecc_key *key);
void wc_ecc_free(ecc_key *k);
int wc_ed25519_init(ed25519_key *k);
int wc_ed25519_import_public(const byte *in, word32 inLen, ed25519_key *k);
int wc_ed25519_verify_msg(const byte *sig, word32 siglen, const byte *msg, word32 msgLen, int *res, ed25519_key *key);
void wc_ed25519_free(ed25519_key *k);

/* ---- mbedTLS ---- */
OPQ(mbedtls_gcm_context); OPQ(mbedtls_aes_context); OPQ(mbedtls_md_info_t); OPQ(mbedtls_ctr_drbg_context);
typedef enum { MBEDTLS_CIPHER_ID_AES = 2 } mbedtls_cipher_id_t;
typedef enum { MBEDTLS_MD_SHA256 = 9 } mbedtls_md_type_t;
#define MBEDTLS_GCM_ENCRYPT 1
#define MBEDTLS_AES_ENCRYPT 1
void mbedtls_gcm_init(mbedtls_gcm_context *c);
int mbedtls_gcm_setkey(mbedtls_gcm_context *c, mbedtls_cipher_id_t cipher, const unsigned char *key, unsigned int keybits);
int mbedtls_gcm_crypt_and_tag(mbedtls_gcm_context *c, int mode, size_t length, const unsigned char *iv, size_t iv_len,
                              const unsigned char *add, size_t add_len, const unsigned char *input,
                              unsigned char *output, size_t tag_len, unsigned char *tag);
int mbedtls_gcm_auth_decrypt(mbedtls_gcm_context *c, size_t length, const unsigned char *iv, size_t iv_len,
                             const unsigned char *add, size_t add_len, const unsigned char *tag, size_t tag_len,
                             const unsigned char *input, unsigned char *output);
void mbedtls_gcm_free(mbedtls_gcm_context *c);
void mbedtls_aes_init(mbedtls_aes_context *c);
int mbedtls_aes_setkey_enc(mbedtls_aes_context *c, const unsigned char *key, unsigned int keybits);
int mbedtls_aes_crypt_ecb(mbedtls_aes_context *c, int mode, const unsigned char input[16], unsigned char output[16]);
void mbedtls_aes_free(mbedtls_aes_context *c);
const mbedtls_md_info_t *mbedtls_md_info_from_type(mbedtls_md_type_t t);
int mbedtls_md_hmac(const mbedtls_md_info_t *info, const unsigned char *key, size_t keylen,
                    const unsigned char *input, size_t ilen, unsigned char *output);
int mbedtls_ctr_drbg_random(void *p_rng, unsigned char *output, size_t output_len);
void mbedtls_platform_zeroize(void *buf, size_t len);
int mbedtls_ct_memcmp(const void *a, const void *b, size_t n);

/* ---- PSA ---- */
typedef int32_t psa_status_t;
typedef uint32_t psa_key_id_t, psa_algorithm_t, psa_key_usage_t;
typedef uint16_t psa_key_type_t, psa_key_derivation_step_t;
OPQ(psa_key_attributes_t); OPQ(psa_key_derivation_operation_t);
#define PSA_SUCCESS 0
#define PSA_KEY_ATTRIBUTES_INIT {{0}}
#define PSA_KEY_DERIVATION_OPERATION_INIT {{0}}
#define PSA_ALG_SHA_256 0x02000009u
#define PSA_ALG_GCM 0x05500200u
#define PSA_ALG_HMAC(h) (0x03800000u | ((h) & 0xffu))
#define PSA_ALG_PBKDF2_HMAC(h) (0x08800100u | ((h) & 0xffu))
#define PSA_ALG_ECDSA(h) (0x06000600u | ((h) & 0xffu))
#define PSA_KEY_TYPE_AES 0x2400
#define PSA_KEY_USAGE_ENCRYPT 0x100u
#define PSA_KEY_USAGE_DECRYPT 0x200u
#define PSA_KEY_DERIVATION_INPUT_PASSWORD 0x0102
#define PSA_KEY_DERIVATION_INPUT_SALT 0x0202
#define PSA_KEY_DERIVATION_INPUT_COST 0x0204
void psa_set_key_usage_flags(psa_key_attributes_t *a, psa_key_usage_t u);
void psa_set_key_algorithm(psa_key_attributes_t *a, psa_algorithm_t alg);
void psa_set_key_type(psa_key_attributes_t *a, psa_key_type_t t);
psa_status_t psa_import_key(const psa_key_attributes_t *a, const uint8_t *data, size_t len, psa_key_id_t *key);
psa_status_t psa_export_key(psa_key_id_t key, uint8_t *data, size_t size, size_t *len);
psa_status_t psa_destroy_key(psa_key_id_t key);
psa_status_t psa_generate_random(uint8_t *out, size_t n);
psa_status_t psa_aead_encrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *nonce, size_t nonce_len,
                              const uint8_t *aad, size_t aad_len, const uint8_t *pt, size_t pt_len,
                              uint8_t *ct, size_t ct_size, size_t *ct_len);
psa_status_t psa_aead_decrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *nonce, size_t nonce_len,
                              const uint8_t *aad, size_t aad_len, const uint8_t *ct, size_t ct_len,
                              uint8_t *pt, size_t pt_size, size_t *pt_len);
psa_status_t psa_mac_compute(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t n,
                             uint8_t *mac, size_t mac_size, size_t *mac_len);
psa_status_t psa_mac_verify(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t n,
                            const uint8_t *mac, size_t mac_len);
psa_status_t psa_verify_message(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t n,
                                const uint8_t *sig, size_t sig_len);
psa_status_t psa_key_derivation_setup(psa_key_derivation_operation_t *op, psa_algorithm_t alg);
psa_status_t psa_key_derivation_input_integer(psa_key_derivation_operation_t *op, psa_key_derivation_step_t step, uint64_t v);
psa_status_t psa_key_derivation_input_bytes(psa_key_derivation_operation_t *op, psa_key_derivation_step_t step,
                                            const uint8_t *data, size_t len);
psa_status_t psa_key_derivation_output_bytes(psa_key_derivation_operation_t *op, uint8_t *out, size_t n);
psa_status_t psa_key_derivation_abort(psa_key_derivation_operation_t *op);

/* ---- TinyCrypt ---- */
#define TC_CRYPTO_SUCCESS 1
#define TC_CRYPTO_FAIL 0
#define TC_AES_BLOCK_SIZE 16
typedef struct tc_aes_key_sched_struct { unsigned int words[44]; } *TCAesKeySched_t;
typedef struct tc_ccm_mode_struct { TCAesKeySched_t sched; uint8_t *nonce; unsigned int mlen; } *TCCcmMode_t;
typedef struct tc_hmac_state_struct { uint64_t opaque[64]; } *TCHmacState_t;
typedef struct tc_hmac_prng_struct { uint64_t opaque[64]; } *TCHmacPrng_t;
int tc_aes128_set_encrypt_key(TCAesKeySched_t s, const uint8_t *k);
int tc_ctr_mode(uint8_t *out, unsigned int outlen, const uint8_t *in, unsigned int inlen, uint8_t *ctr, const TCAesKeySched_t sched);
int tc_cbc_mode_encrypt(uint8_t *out, unsigned int outlen, const uint8_t *in, unsigned int inlen,
                        const uint8_t *iv, const TCAesKeySched_t sched);
int tc_ccm_config(TCCcmMode_t c, TCAesKeySched_t sched, uint8_t *nonce, unsigned int nlen, unsigned int mlen);
int tc_ccm_generation_encryption(uint8_t *out, unsigned int olen, const uint8_t *associated_data, unsigned int alen,
                                 const uint8_t *payload, unsigned int plen, TCCcmMode_t c);
int tc_hmac_set_key(TCHmacState_t ctx, const uint8_t *key, unsigned int key_size);
int tc_hmac_init(TCHmacState_t ctx);
int tc_hmac_update(TCHmacState_t ctx, const void *data, unsigned int data_length);
int tc_hmac_final(uint8_t *tag, unsigned int taglen, TCHmacState_t ctx);
int tc_hmac_prng_generate(uint8_t *out, unsigned int outlen, TCHmacPrng_t prng);

/* ---- BearSSL ---- */
typedef struct br_hash_class_ br_hash_class;
typedef struct br_prng_class_ br_prng_class;
typedef struct br_block_ctr_class_ br_block_ctr_class;
struct br_hash_class_ { int id; };
extern const br_hash_class br_sha256_vtable;
typedef struct { const br_block_ctr_class *vtable; uint32_t skey[60]; unsigned rounds; } br_aes_ct_ctr_keys;
typedef void (*br_ghash)(void *y, const void *h, const void *data, size_t len);
void br_ghash_ctmul32(void *y, const void *h, const void *data, size_t len);
OPQ(br_gcm_context); OPQ(br_hmac_key_context); OPQ(br_hmac_context);
typedef struct { const br_prng_class *vtable; uint64_t opaque[16]; } br_hmac_drbg_context;
typedef int (*br_prng_seeder)(const br_prng_class **ctx);
br_prng_seeder br_prng_seeder_system(const char **name);
void br_aes_ct_ctr_init(br_aes_ct_ctr_keys *ctx, const void *key, size_t len);
uint32_t br_aes_ct_ctr_run(const br_aes_ct_ctr_keys *ctx, const void *iv, uint32_t cc, void *data, size_t len);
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
void br_hmac_drbg_init(br_hmac_drbg_context *ctx, const br_hash_class *digest_class, const void *seed, size_t seed_len);
void br_hmac_drbg_generate(br_hmac_drbg_context *ctx, void *out, size_t len);

/* ---- Monocypher ---- */
int crypto_eddsa_check(const uint8_t signature[64], const uint8_t public_key[32], const uint8_t *message, size_t message_size);
void crypto_blake2b_keyed(uint8_t *hash, size_t hash_size, const uint8_t *key, size_t key_size,
                          const uint8_t *message, size_t message_size);
int crypto_verify16(const uint8_t a[16], const uint8_t b[16]);
void crypto_wipe(void *secret, size_t size);

/* ---- libsodium ---- */
#define crypto_secretbox_KEYBYTES 32
#define crypto_secretbox_NONCEBYTES 24
#define crypto_secretbox_MACBYTES 16
#define crypto_sign_PUBLICKEYBYTES 32
#define crypto_sign_SECRETKEYBYTES 64
#define crypto_sign_BYTES 64
#define crypto_hash_sha256_BYTES 32
#define crypto_pwhash_SALTBYTES 16
#define crypto_pwhash_OPSLIMIT_MODERATE 3U
#define crypto_pwhash_MEMLIMIT_MODERATE 268435456U
#define crypto_pwhash_ALG_DEFAULT 2
int crypto_secretbox_easy(unsigned char *c, const unsigned char *m, unsigned long long mlen,
                          const unsigned char *n, const unsigned char *k);
int crypto_secretbox_open_easy(unsigned char *m, const unsigned char *c, unsigned long long clen,
                               const unsigned char *n, const unsigned char *k);
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);
int crypto_sign_verify_detached(const unsigned char *sig, const unsigned char *m, unsigned long long mlen,
                                const unsigned char *pk);
int crypto_hash_sha256(unsigned char *out, const unsigned char *in, unsigned long long inlen);
int crypto_pwhash(unsigned char *const out, unsigned long long outlen, const char *const passwd,
                  unsigned long long passwdlen, const unsigned char *const salt,
                  unsigned long long opslimit, size_t memlimit, int alg);
void randombytes_buf(void *const buf, const size_t size);
void sodium_memzero(void *const pnt, const size_t len);
#endif
