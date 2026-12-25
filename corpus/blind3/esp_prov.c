/* Greenhouse controller, ESP32, ESP-IDF 4.4 (mbedTLS 2.28). Provisioning and telemetry. */
#include "fw.h"

typedef int esp_err_t;
typedef uint32_t nvs_handle_t;
typedef struct httpd_req httpd_req_t;
typedef struct esp_mqtt_client *esp_mqtt_client_handle_t;
#define ESP_OK 0
#define ESP_FAIL (-1)
#define ESP_ERR_INVALID_SIZE 0x104
#define ESP_ERR_INVALID_CRC 0x109
#define ESP_LOG_INFO 3
void esp_log_write(int level, const char *tag, const char *format, ...);
#define ESP_LOGI(tag, fmt, ...) esp_log_write(ESP_LOG_INFO, tag, "I " fmt "\n", ##__VA_ARGS__)
#define ESP_RETURN_ON_FALSE(c, e) do { if (!(c)) return (e); } while (0)
void esp_fill_random(void *buf, size_t len);
esp_err_t nvs_get_blob(nvs_handle_t handle, const char *key, void *out_value, size_t *length);
esp_err_t nvs_set_blob(nvs_handle_t handle, const char *key, const void *value, size_t length);
esp_err_t nvs_commit(nvs_handle_t handle);
int esp_mqtt_client_publish(esp_mqtt_client_handle_t client, const char *topic, const char *data, int len, int qos,
                            int retain);
esp_err_t httpd_req_get_hdr_value_str(httpd_req_t *r, const char *field, char *val, size_t val_size);
int httpd_req_recv(httpd_req_t *r, char *buf, size_t buf_len);
esp_err_t rules_load(const char *json, size_t len);
esp_err_t wifi_join(const char *ssid, const char *pass);

typedef struct { char ssid[33]; char pass[65]; } wifi_cred_t;
typedef struct PACKED { uint8_t iv[12]; uint8_t tag[16]; uint16_t len; uint8_t ct[512]; } cfg_blob_t;

static const char *TAG = "prov";
static nvs_handle_t s_nvs;
static esp_mqtt_client_handle_t s_mqtt;
static char s_json[513];

static esp_err_t key_from_nvs(const char *name, uint8_t *key, size_t want)
{
    size_t n = want;
    esp_err_t err = nvs_get_blob(s_nvs, name, key, &n);
    return (err == ESP_OK && n == want) ? ESP_OK : ESP_FAIL;
}

static size_t pkcs7(uint8_t *buf, size_t n)
{
    uint8_t pad = (uint8_t)(16 - n % 16);
    memset(buf + n, pad, pad);
    return n + pad;
}

esp_err_t bad_tele_publish(const char *json)
{
    uint8_t msg[16 + 272], iv[16], pt[272], key[16];
    size_t n = strlen(json);
    mbedtls_aes_context aes;
    int rc;

    ESP_RETURN_ON_FALSE(n <= 256, ESP_ERR_INVALID_SIZE);
    ESP_RETURN_ON_FALSE(key_from_nvs("tele_enc", key, sizeof key) == ESP_OK, ESP_FAIL);
    memcpy(pt, json, n);
    n = pkcs7(pt, n);
    esp_fill_random(iv, sizeof iv);
    memcpy(msg, iv, sizeof iv);
    mbedtls_aes_init(&aes);
    rc = mbedtls_aes_setkey_enc(&aes, key, 128);
    if (rc == 0)
        rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, n, iv, pt, msg + 16); // expect: unauth-crypto
    mbedtls_aes_free(&aes);
    mbedtls_platform_zeroize(key, sizeof key);
    if (rc != 0)
        return ESP_FAIL;
    return esp_mqtt_client_publish(s_mqtt, "gh/tele", (const char *)msg, (int)(16 + n), 1, 0) < 0 ? ESP_FAIL : ESP_OK;
}

esp_err_t ok_tele_publish(const char *json)
{
    uint8_t msg[16 + 272 + 32], iv[16], pt[272], ke[16], km[32];
    size_t n = strlen(json);
    mbedtls_aes_context aes;
    int rc = -1;

    ESP_RETURN_ON_FALSE(n <= 256, ESP_ERR_INVALID_SIZE);
    memcpy(pt, json, n);
    n = pkcs7(pt, n);
    esp_fill_random(iv, sizeof iv);
    memcpy(msg, iv, sizeof iv);
    mbedtls_aes_init(&aes);
    if (key_from_nvs("tele_enc", ke, sizeof ke) == ESP_OK && key_from_nvs("tele_mac", km, sizeof km) == ESP_OK)
        rc = mbedtls_aes_setkey_enc(&aes, ke, 128);
    if (rc == 0)
        rc = mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, n, iv, pt, msg + 16);
    if (rc == 0)
        rc = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), km, sizeof km, msg, 16 + n, msg + 16 + n);
    mbedtls_aes_free(&aes);
    mbedtls_platform_zeroize(ke, sizeof ke);
    mbedtls_platform_zeroize(km, sizeof km);
    if (rc != 0)
        return ESP_FAIL;
    return esp_mqtt_client_publish(s_mqtt, "gh/tele", (const char *)msg, (int)(16 + n + 32), 1, 0) < 0 ? ESP_FAIL
                                                                                                       : ESP_OK;
}

esp_err_t bad_wifi_apply(const wifi_cred_t *c)
{
    esp_err_t err = nvs_set_blob(s_nvs, "wifi", c, sizeof *c);

    if (err == ESP_OK)
        err = nvs_commit(s_nvs);
    if (err != ESP_OK)
        return err;
    ESP_LOGI(TAG, "joining ssid=%s psk=%s", c->ssid, c->pass); // expect: secret-logged
    return wifi_join(c->ssid, c->pass);
}

esp_err_t ok_wifi_apply(const wifi_cred_t *c)
{
    esp_err_t err = nvs_set_blob(s_nvs, "wifi", c, sizeof *c);

    if (err == ESP_OK)
        err = nvs_commit(s_nvs);
    if (err != ESP_OK)
        return err;
    ESP_LOGI(TAG, "joining ssid=%s psk=%s", c->ssid, c->pass[0] ? "set" : "none");
    return wifi_join(c->ssid, c->pass);
}

esp_err_t bad_rules_post(httpd_req_t *req)
{
    char val[12];
    int len, got;

    if (httpd_req_get_hdr_value_str(req, "X-Rules-Length", val, sizeof val) != ESP_OK)
        return ESP_FAIL;
    len = atoi(val);
    if (len > (int)sizeof s_json - 1)
        return ESP_ERR_INVALID_SIZE;
    got = httpd_req_recv(req, s_json, len); // expect: signed-length
    if (got <= 0)
        return ESP_FAIL;
    s_json[got] = '\0';
    return rules_load(s_json, (size_t)got);
}

esp_err_t ok_rules_post(httpd_req_t *req)
{
    char val[12];
    int len, got;

    if (httpd_req_get_hdr_value_str(req, "X-Rules-Length", val, sizeof val) != ESP_OK)
        return ESP_FAIL;
    len = atoi(val);
    if (len <= 0 || len > (int)sizeof s_json - 1)
        return ESP_ERR_INVALID_SIZE;
    got = httpd_req_recv(req, s_json, len);
    if (got <= 0)
        return ESP_FAIL;
    s_json[got] = '\0';
    return rules_load(s_json, (size_t)got);
}

esp_err_t bad_cfg_unseal(const cfg_blob_t *b)
{
    mbedtls_gcm_context gcm;
    uint8_t key[32];

    ESP_RETURN_ON_FALSE(b->len <= sizeof b->ct, ESP_ERR_INVALID_SIZE);
    ESP_RETURN_ON_FALSE(key_from_nvs("cfg_key", key, sizeof key) == ESP_OK, ESP_FAIL);
    mbedtls_gcm_init(&gcm);
    if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256) != 0) {
        mbedtls_gcm_free(&gcm);
        mbedtls_platform_zeroize(key, sizeof key);
        return ESP_FAIL;
    }
    mbedtls_gcm_auth_decrypt(&gcm, b->len, b->iv, 12, NULL, 0, b->tag, 16, b->ct, (uint8_t *)s_json); // expect: verify-ignored
    mbedtls_gcm_free(&gcm);
    mbedtls_platform_zeroize(key, sizeof key);
    s_json[b->len] = '\0';
    return rules_load(s_json, b->len);
}

esp_err_t ok_cfg_unseal(const cfg_blob_t *b)
{
    mbedtls_gcm_context gcm;
    uint8_t key[32];
    int rc;

    ESP_RETURN_ON_FALSE(b->len <= sizeof b->ct, ESP_ERR_INVALID_SIZE);
    ESP_RETURN_ON_FALSE(key_from_nvs("cfg_key", key, sizeof key) == ESP_OK, ESP_FAIL);
    mbedtls_gcm_init(&gcm);
    rc = mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key, 256);
    rc = rc ? rc : mbedtls_gcm_auth_decrypt(&gcm, b->len, b->iv, 12, NULL, 0, b->tag, 16, b->ct, (uint8_t *)s_json);
    mbedtls_gcm_free(&gcm);
    mbedtls_platform_zeroize(key, sizeof key);
    if (rc != 0)
        return ESP_ERR_INVALID_CRC;
    s_json[b->len] = '\0';
    return rules_load(s_json, b->len);
}
