/*
 * fw.h - shared types and prototypes for the modules in this folder.
 *
 * Trimmed stand-ins for the SDK, RTOS and crypto headers each module would
 * normally include. Only what the modules use is declared here.
 */
#ifndef FW_H
#define FW_H

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define PACKED __attribute__((packed))
#ifndef MIN
#define MIN(a, b) (((a) < (b)) ? (a) : (b))
#endif
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

static inline uint16_t get_le16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static inline uint16_t get_be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static inline uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline uint32_t get_le32(const uint8_t *p)
{
	return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | p[0];
}
static inline void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline void put_le32(uint8_t *p, uint32_t v)
{
	p[3] = (uint8_t)(v >> 24); p[2] = (uint8_t)(v >> 16); p[1] = (uint8_t)(v >> 8); p[0] = (uint8_t)v;
}

/* ---- Zephyr ---------------------------------------------------------- */
#undef LOG_ERR
#define LOG_INF(...) zlog_put(3, __VA_ARGS__)
#define LOG_WRN(...) zlog_put(2, __VA_ARGS__)
#define LOG_ERR(...) zlog_put(1, __VA_ARGS__)
void zlog_put(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

struct flash_area { uint8_t fa_id; off_t fa_off; size_t fa_size; };
int flash_area_open(uint8_t id, const struct flash_area **fa);
void flash_area_close(const struct flash_area *fa);
int flash_area_read(const struct flash_area *fa, off_t off, void *dst, size_t len);
int flash_area_write(const struct flash_area *fa, off_t off, const void *src, size_t len);
int flash_area_erase(const struct flash_area *fa, off_t off, size_t len);
int boot_request_upgrade(int permanent);
int sys_csrand_get(void *dst, size_t len);              /* 0 on success */
int settings_save_one(const char *name, const void *value, size_t len);

/* ---- TinyCrypt / micro-ecc ------------------------------------------- */
#define TC_CRYPTO_SUCCESS 1
#define TC_CRYPTO_FAIL 0
struct tc_sha256_state_struct { uint32_t iv[8]; uint64_t bits; uint8_t left[64]; size_t off; };
struct tc_hmac_state_struct { struct tc_sha256_state_struct hash; uint8_t key[128]; };
int tc_sha256_init(struct tc_sha256_state_struct *s);
int tc_sha256_update(struct tc_sha256_state_struct *s, const uint8_t *data, size_t len);
int tc_sha256_final(uint8_t *digest, struct tc_sha256_state_struct *s);
int tc_hmac_set_key(struct tc_hmac_state_struct *c, const uint8_t *key, unsigned int len);
int tc_hmac_init(struct tc_hmac_state_struct *c);
int tc_hmac_update(struct tc_hmac_state_struct *c, const void *data, unsigned int len);
int tc_hmac_final(uint8_t *tag, unsigned int taglen, struct tc_hmac_state_struct *c); /* clears *c */
int _compare(const uint8_t *a, const uint8_t *b, size_t size);  /* constant time, 0 if equal */
void _set_secure(void *to, uint8_t val, unsigned int len);
typedef const struct uECC_Curve_t *uECC_Curve;
uECC_Curve uECC_secp256r1(void);
int uECC_verify(const uint8_t *pub, const uint8_t *hash, unsigned hash_size,
		const uint8_t *sig, uECC_Curve curve);          /* 1 if valid */

/* ---- ESP-IDF --------------------------------------------------------- */
typedef int esp_err_t;
#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERR_INVALID_ARG 0x102
#define ESP_ERR_INVALID_SIZE 0x104
#define ESP_ERR_NOT_FOUND 0x105
#define ESP_ERR_INVALID_CRC 0x109
#define ESP_ERR_INVALID_VERSION 0x10A
#define ESP_ERR_OTA_VALIDATE_FAILED 0x1503
#define ESP_LOGE(tag, ...) esp_log_put(1, tag, __VA_ARGS__)
#define ESP_LOGW(tag, ...) esp_log_put(2, tag, __VA_ARGS__)
#define ESP_LOGI(tag, ...) esp_log_put(3, tag, __VA_ARGS__)
void esp_log_put(int lvl, const char *tag, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
typedef uint32_t esp_ota_handle_t;
typedef struct { uint32_t address; uint32_t size; char label[17]; } esp_partition_t;
typedef struct esp_http_client *esp_http_client_handle_t;
const esp_partition_t *esp_ota_get_next_update_partition(const esp_partition_t *start);
esp_err_t esp_ota_begin(const esp_partition_t *p, size_t size, esp_ota_handle_t *h);
esp_err_t esp_ota_write(esp_ota_handle_t h, const void *data, size_t len);
esp_err_t esp_ota_end(esp_ota_handle_t h);
esp_err_t esp_ota_abort(esp_ota_handle_t h);
esp_err_t esp_ota_set_boot_partition(const esp_partition_t *p);
int esp_http_client_read(esp_http_client_handle_t c, char *buf, int len);
uint32_t app_version_num(void);

/* ---- Mbed TLS -------------------------------------------------------- */
typedef enum { MBEDTLS_MD_NONE = 0, MBEDTLS_MD_MD5, MBEDTLS_MD_SHA1, MBEDTLS_MD_SHA256 } mbedtls_md_type_t;
typedef struct { uint32_t s[27]; } mbedtls_sha256_context;
typedef struct { const void *info; void *ctx; } mbedtls_pk_context;
typedef struct { uint32_t rk[70]; } mbedtls_aes_context;
typedef struct { uint32_t s[100]; } mbedtls_gcm_context;
typedef struct { uint32_t s[90]; } mbedtls_ctr_drbg_context;
#define MBEDTLS_AES_ENCRYPT 1
#define MBEDTLS_AES_DECRYPT 0
#define MBEDTLS_GCM_ENCRYPT 1
#define MBEDTLS_CIPHER_ID_AES 2
void mbedtls_sha256_init(mbedtls_sha256_context *c);
void mbedtls_sha256_free(mbedtls_sha256_context *c);
int mbedtls_sha256_starts(mbedtls_sha256_context *c, int is224);
int mbedtls_sha256_update(mbedtls_sha256_context *c, const unsigned char *in, size_t len);
int mbedtls_sha256_finish(mbedtls_sha256_context *c, unsigned char *out);
int mbedtls_sha256(const unsigned char *in, size_t len, unsigned char *out, int is224);
int mbedtls_pk_verify(mbedtls_pk_context *ctx, mbedtls_md_type_t md, const unsigned char *hash,
		      size_t hash_len, const unsigned char *sig, size_t sig_len);
void mbedtls_aes_init(mbedtls_aes_context *c);
void mbedtls_aes_free(mbedtls_aes_context *c);
int mbedtls_aes_setkey_enc(mbedtls_aes_context *c, const unsigned char *key, unsigned bits);
int mbedtls_aes_crypt_ecb(mbedtls_aes_context *c, int mode, const unsigned char in[16], unsigned char out[16]);
void mbedtls_gcm_init(mbedtls_gcm_context *c);
void mbedtls_gcm_free(mbedtls_gcm_context *c);
int mbedtls_gcm_setkey(mbedtls_gcm_context *c, int cipher, const unsigned char *key, unsigned bits);
int mbedtls_gcm_crypt_and_tag(mbedtls_gcm_context *c, int mode, size_t len, const unsigned char *iv,
			      size_t iv_len, const unsigned char *aad, size_t aad_len, const unsigned char *in,
			      unsigned char *out, size_t tag_len, unsigned char *tag);
int mbedtls_gcm_auth_decrypt(mbedtls_gcm_context *c, size_t len, const unsigned char *iv, size_t iv_len,
			     const unsigned char *aad, size_t aad_len, const unsigned char *tag, size_t tag_len,
			     const unsigned char *in, unsigned char *out);
int mbedtls_ctr_drbg_random(void *p_rng, unsigned char *out, size_t len);
void mbedtls_platform_zeroize(void *buf, size_t len);

/* ---- STM32 HAL / FatFs ----------------------------------------------- */
typedef enum { HAL_OK = 0, HAL_ERROR, HAL_BUSY, HAL_TIMEOUT } HAL_StatusTypeDef;
typedef struct { void *Instance; } UART_HandleTypeDef;
#define FLASH_TYPEPROGRAM_DOUBLEWORD 0u
HAL_StatusTypeDef HAL_FLASH_Unlock(void);
HAL_StatusTypeDef HAL_FLASH_Lock(void);
HAL_StatusTypeDef HAL_FLASH_Program(uint32_t type, uint32_t addr, uint64_t data);
HAL_StatusTypeDef HAL_UART_Receive(UART_HandleTypeDef *h, uint8_t *data, uint16_t size, uint32_t timeout);
HAL_StatusTypeDef flash_erase_range(uint32_t addr, uint32_t len);
/* Lowest version allowed to run. OTP counter, raised by the app after a good start. */
uint32_t Boot_MinVersion(void);
extern UART_HandleTypeDef huart1;
typedef struct { uint32_t fptr; uint32_t fsize; } FIL;
typedef unsigned int UINT;
typedef enum { FR_OK = 0, FR_DISK_ERR } FRESULT;
#define FA_READ 0x01
FRESULT f_open(FIL *fp, const char *path, uint8_t mode);
FRESULT f_read(FIL *fp, void *buf, UINT btr, UINT *br);
FRESULT f_lseek(FIL *fp, uint32_t ofs);
FRESULT f_close(FIL *fp);
uint16_t crc16_ccitt(const uint8_t *p, size_t n);

/* ---- Metering platform ----------------------------------------------- */
bool EE_Read(uint16_t u16Addr, void *pvDst, uint16_t u16Len);
bool EE_Write(uint16_t u16Addr, const void *pvSrc, uint16_t u16Len);
bool HW_AesCtr(const uint8_t *pu8Key, const uint8_t *pu8Ctr, const uint8_t *pu8In, uint8_t *pu8Out, uint16_t u16Len);
void RELAY_Set(bool bClosed, uint8_t u8DelayMin);
bool RTC_SetEpoch(uint32_t u32Epoch);

/* ---- LoRa node platform ---------------------------------------------- */
typedef struct { uint8_t ksch[240]; uint8_t rnd; } aes_context;
typedef struct { aes_context rijndael; uint8_t X[16]; uint8_t M_last[16]; uint32_t M_n; } AES_CMAC_CTX;
uint8_t aes_set_key(const uint8_t *key, uint8_t keylen, aes_context *ctx);  /* 0 on success */
uint8_t aes_encrypt(const uint8_t in[16], uint8_t out[16], const aes_context *ctx);
void AES_CMAC_Init(AES_CMAC_CTX *ctx);
void AES_CMAC_SetKey(AES_CMAC_CTX *ctx, const uint8_t key[16]);
void AES_CMAC_Update(AES_CMAC_CTX *ctx, const uint8_t *data, uint32_t len);
void AES_CMAC_Final(uint8_t digest[16], AES_CMAC_CTX *ctx);
bool AesCcmSeal(const uint8_t key[16], const uint8_t nonce[13], const uint8_t *aad, uint8_t aadLen,
		const uint8_t *in, uint8_t inLen, uint8_t *out, uint8_t tag[16]);
bool NvmReadKey(uint8_t keyId, uint8_t key[16]);
/* Adds one to the stored counter, commits it, then hands back the new value. */
bool NvmCounterNext(uint8_t counterId, uint32_t *value);
bool ExtFlashWrite(uint32_t addr, const uint8_t *src, uint16_t len);
void SecureWipe(void *p, size_t len);
struct Radio_s {
	void (*Standby)(void);
	bool (*Send)(const uint8_t *buf, uint8_t size);
};
extern const struct Radio_s Radio;

/* ---- FreeRTOS + wolfSSL ---------------------------------------------- */
typedef uint8_t byte;
typedef uint32_t word32;
typedef struct { uint8_t p[32]; int have; } ed25519_key;
int wc_ed25519_init(ed25519_key *k);
void wc_ed25519_free(ed25519_key *k);
int wc_ed25519_import_public(const byte *in, word32 len, ed25519_key *k);
int wc_ed25519_verify_msg(const byte *sig, word32 siglen, const byte *msg, word32 msglen, int *stat, ed25519_key *k);
void ForceZero(void *mem, word32 len);
void vTaskDelay(uint32_t ticks);
#define pdMS_TO_TICKS(ms) (ms)
void dbg_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
int kv_set(const char *key, const void *val, size_t len);
int kv_get(const char *key, void *val, size_t len);              /* bytes read, or < 0 */
const uint8_t *bank_ptr(int bank);
uint32_t bank_size(int bank);
int bank_set_boot(int bank);
uint32_t crc32_calc(const uint8_t *p, size_t n);

/* ---- PSA Crypto + pump platform -------------------------------------- */
typedef int32_t psa_status_t;
typedef uint32_t psa_key_id_t;
typedef uint32_t psa_algorithm_t;
typedef struct { uint32_t type; uint32_t bits; uint32_t usage; psa_algorithm_t alg; } psa_key_attributes_t;
#define PSA_SUCCESS ((psa_status_t)0)
#define PSA_ERROR_INVALID_SIGNATURE ((psa_status_t)-149)
#define PSA_ERROR_INVALID_ARGUMENT ((psa_status_t)-135)
#define PSA_ERROR_GENERIC_ERROR ((psa_status_t)-132)
#define PSA_ALG_CMAC ((psa_algorithm_t)0x03c00200)
#define PSA_ALG_ECDH ((psa_algorithm_t)0x09020000)
psa_status_t psa_mac_verify(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *in, size_t in_len,
			    const uint8_t *mac, size_t mac_len);
psa_status_t psa_raw_key_agreement(psa_algorithm_t alg, psa_key_id_t priv, const uint8_t *peer, size_t peer_len,
				   uint8_t *out, size_t out_size, size_t *out_len);
psa_status_t psa_import_key(const psa_key_attributes_t *attr, const uint8_t *data, size_t len, psa_key_id_t *key);
psa_status_t Crypto_HkdfSha256(const uint8_t *ikm, size_t ikmLen, const char *info, uint8_t *okm, size_t okmLen);
extern const psa_key_attributes_t g_cmacKeyAttr;
void Motor_StartBolus(uint32_t microUnits);
void Alarm_Raise(uint16_t code);

/* ---- OpenSSL (embedded Linux) ---------------------------------------- */
typedef struct evp_md_st EVP_MD;
const EVP_MD *EVP_sha256(void);
int RAND_bytes(unsigned char *buf, int num);                     /* 1 on success */
int PKCS5_PBKDF2_HMAC(const char *pass, int passlen, const unsigned char *salt, int saltlen, int iter,
		      const EVP_MD *digest, int keylen, unsigned char *out);  /* 1 on success */
void OPENSSL_cleanse(void *ptr, size_t len);

/* ---- Autopilot + Monocypher ------------------------------------------ */
typedef uint64_t hrt_abstime;
hrt_abstime hrt_absolute_time(void);                             /* microseconds since boot */
void crypto_aead_lock(uint8_t *cipher, uint8_t mac[16], const uint8_t key[32], const uint8_t nonce[24],
		      const uint8_t *ad, size_t ad_size, const uint8_t *plain, size_t size);
void crypto_wipe(void *p, size_t len);
int uart_write_all(int fd, const uint8_t *buf, size_t len);
#define PX4_WARN(...) dbg_printf(__VA_ARGS__)

/* ---- AUTOSAR flash bootloader ---------------------------------------- */
typedef uint8_t uint8;
typedef uint16_t uint16;
typedef uint32_t uint32;
typedef uint8_t boolean;
typedef uint8 Std_ReturnType;
#define E_OK ((Std_ReturnType)0x00u)
#define E_NOT_OK ((Std_ReturnType)0x01u)
#define TRUE 1u
#define FALSE 0u
#define NULL_PTR ((void *)0)
typedef enum { CRYPTO_E_VER_OK = 0, CRYPTO_E_VER_NOT_OK = 1 } Crypto_VerifyResultType;
Std_ReturnType Csm_SignatureVerify(uint32 jobId, const uint8 *dataPtr, uint32 dataLength, const uint8 *signaturePtr,
				   uint32 signatureLength, Crypto_VerifyResultType *verifyPtr);
Std_ReturnType Csm_RandomGenerate(uint32 jobId, uint8 *resultPtr, uint32 *resultLengthPtr);
Std_ReturnType Bank_Activate(uint8 bank);
const uint8 *Bank_GetBase(uint8 bank);
uint8 Bank_GetActive(void);
void Dem_ReportErrorStatus(uint16 eventId, uint8 status);

/* ---- ThreadX + BearSSL ----------------------------------------------- */
typedef unsigned long ULONG;
ULONG tx_time_get(void);
typedef struct { uint32_t skey[60]; unsigned num_rounds; } br_aes_ct_cbcdec_keys;
typedef struct { int id; } br_hash_class;
typedef struct { const br_hash_class *dig; uint8_t ksi[64], kso[64]; } br_hmac_key_context;
typedef struct { uint8_t dig[208]; uint8_t kso[64]; size_t out_len; } br_hmac_context;
typedef struct { const void *vt; uint8_t K[64], V[64]; const br_hash_class *dig; } br_hmac_drbg_context;
extern const br_hash_class br_sha256_vtable;
void br_aes_ct_cbcdec_init(br_aes_ct_cbcdec_keys *c, const void *key, size_t len);
void br_aes_ct_cbcdec_run(const br_aes_ct_cbcdec_keys *c, void *iv, void *data, size_t len);
void br_hmac_key_init(br_hmac_key_context *kc, const br_hash_class *dig, const void *key, size_t len);
void br_hmac_init(br_hmac_context *c, const br_hmac_key_context *kc, size_t out_len);
void br_hmac_update(br_hmac_context *c, const void *data, size_t len);
size_t br_hmac_out(const br_hmac_context *c, void *out);
void br_hmac_drbg_init(br_hmac_drbg_context *c, const br_hash_class *dig, const void *seed, size_t len);
void br_hmac_drbg_generate(br_hmac_drbg_context *c, void *out, size_t len);
int ct_memeq(const void *a, const void *b, size_t n);            /* constant time, 1 if equal */
void secure_bzero(void *p, size_t n);
int trng_read(uint8_t *dst, size_t len);                         /* 0 on success */
int se_read_key(int slot, uint8_t *dst, size_t len);             /* 0 on success */
int nfc_transceive(const uint8_t *tx, size_t tx_len, uint8_t *rx, size_t rx_max);
void strike_release(unsigned door, unsigned ms);
uint32_t rtc_epoch(void);

/* ---- Home hub platform ----------------------------------------------- */
void hub_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void hub_hexdump(const char *title, const void *p, size_t n);
void lcd_printf(int row, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
int kvs_put_protected(const char *key, const void *val, size_t len);
int zb_transport_key(uint16_t dst, const uint8_t link_key[16], const uint8_t nwk_key[16], uint8_t seq);
int ncp_erase(uint32_t len);
int ncp_write(uint32_t off, const uint8_t *p, size_t len);
int ncp_reboot(void);
uint32_t ncp_version(void);                                      /* last good version, kept by the hub */

/* ---- Vendor public keys, one per product ----------------------------- */
extern const uint8_t lock_vendor_pub[64];
extern const uint8_t boot_vendor_pub[64];
extern const uint8_t evse_vendor_pub[32];

#endif
