/* Doorbell camera: OTA, provisioning, clip store and cloud glue.
 * ESP32-S3, ESP-IDF 5.1, mbedTLS 3.x
 */
#include "fw.h"

static const char *TAG = "doorcam";

#define OTA_BUF         1024
#define THUMB_MAX       4096
#define BODY_MAX        768

struct ota_manifest {
    uint32_t image_len;
    uint8_t  sha256[32];
    uint8_t  sig[72];
    uint8_t  sig_len;
};

struct http_req {
    int         sock;
    const char *content_length;
};

struct thumb_rec {
    uint32_t seq;
    uint32_t len;
    uint8_t  data[THUMB_MAX];
    uint8_t  mac[32];
};

extern int  sock_read_full(int sock, void *dst, size_t len);
extern int  clip_store_put(const struct thumb_rec *rec);
extern int  settings_from_json(const char *json);
extern const uint8_t g_clip_mac_key[32];

static mbedtls_pk_context  s_release_pub;
static mbedtls_aes_context s_clip_aes;

/* Streams the body into the slot and leaves the digest of what was received in out. */
static esp_err_t ota_pull(esp_http_client_handle_t http, const esp_partition_t *part, uint32_t want, uint8_t out[32])
{
    static char buf[OTA_BUF];
    mbedtls_sha256_context sha;
    esp_ota_handle_t h;
    esp_err_t err;
    uint32_t left = want;

    if (want == 0 || want > part->size)
        return ESP_ERR_INVALID_SIZE;
    err = esp_ota_begin(part, want, &h);
    if (err != ESP_OK)
        return err;
    mbedtls_sha256_init(&sha);
    if (mbedtls_sha256_starts(&sha, 0) != 0)
        err = ESP_FAIL;
    while (err == ESP_OK && left > 0) {
        int n = esp_http_client_read(http, buf, left < OTA_BUF ? (int)left : OTA_BUF);
        if (n <= 0 || (uint32_t)n > left || mbedtls_sha256_update(&sha, (unsigned char *)buf, (size_t)n) != 0)
            err = ESP_FAIL;
        else
            err = esp_ota_write(h, buf, (size_t)n);
        if (err == ESP_OK)
            left -= (uint32_t)n;
    }
    if (err == ESP_OK && mbedtls_sha256_finish(&sha, out) != 0)
        err = ESP_FAIL;
    mbedtls_sha256_free(&sha);
    if (err != ESP_OK) {
        esp_ota_abort(h);
        return err;
    }
    return esp_ota_end(h);
}

static esp_err_t ota_version_ok(const esp_partition_t *part)
{
    esp_app_desc_t desc;
    esp_err_t err = esp_ota_get_partition_description(part, &desc);

    if (err == ESP_OK && desc.secure_version < esp_efuse_read_secure_version())
        err = ESP_ERR_INVALID_VERSION;
    return err;
}

/* The manifest is the JSON document next to the image on the download mirror. */
esp_err_t bad_ota_run(esp_http_client_handle_t http, const struct ota_manifest *m)
{
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    uint8_t digest[32];
    esp_err_t err;

    if (part == NULL)
        return ESP_FAIL;
    err = ota_pull(http, part, m->image_len, digest);
    if (err != ESP_OK)
        return err;
    if (memcmp(digest, m->sha256, sizeof digest) != 0) {
        ESP_LOGE(TAG, "ota: digest mismatch");
        return ESP_ERR_INVALID_CRC;
    }
    err = ota_version_ok(part);
    if (err == ESP_OK)
        err = esp_ota_set_boot_partition(part); // expect: unverified-image
    if (err == ESP_OK)
        esp_restart();
    return err;
}

esp_err_t ok_ota_run(esp_http_client_handle_t http, const struct ota_manifest *m)
{
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    uint8_t digest[32];
    esp_err_t err;
    int rc;

    if (part == NULL || m->sig_len > sizeof m->sig)
        return ESP_FAIL;
    err = ota_pull(http, part, m->image_len, digest);
    if (err != ESP_OK)
        return err;
    rc = mbedtls_pk_verify(&s_release_pub, MBEDTLS_MD_SHA256, digest, sizeof digest, m->sig, m->sig_len);
    if (rc != 0) {
        ESP_LOGE(TAG, "ota: rejected (-0x%04x)", (unsigned)-rc);
        return ESP_ERR_INVALID_CRC;
    }
    err = ota_version_ok(part);
    if (err == ESP_OK)
        err = esp_ota_set_boot_partition(part);
    if (err == ESP_OK)
        esp_restart();
    return err;
}

esp_err_t bad_wifi_join(const char *ssid, const char *psk)
{
    wifi_config_t wc = { 0 };
    esp_err_t err;

    if (strlen(ssid) > sizeof wc.sta.ssid || strlen(psk) >= sizeof wc.sta.password)
        return ESP_ERR_INVALID_SIZE;
    memcpy(wc.sta.ssid, ssid, strlen(ssid));
    memcpy(wc.sta.password, psk, strlen(psk));
    ESP_LOGI(TAG, "joining '%s' with '%s'", ssid, psk); // expect: secret-logged
    err = esp_wifi_set_config(WIFI_IF_STA, &wc);
    mbedtls_platform_zeroize(&wc, sizeof wc);
    return err == ESP_OK ? esp_wifi_connect() : err;
}

esp_err_t ok_wifi_join(const char *ssid, const char *psk)
{
    wifi_config_t wc = { 0 };
    esp_err_t err;

    if (strlen(ssid) > sizeof wc.sta.ssid || strlen(psk) >= sizeof wc.sta.password)
        return ESP_ERR_INVALID_SIZE;
    memcpy(wc.sta.ssid, ssid, strlen(ssid));
    memcpy(wc.sta.password, psk, strlen(psk));
    ESP_LOGI(TAG, "joining '%s' (%s)", ssid, psk[0] ? "psk" : "open");
    err = esp_wifi_set_config(WIFI_IF_STA, &wc);
    mbedtls_platform_zeroize(&wc, sizeof wc);
    return err == ESP_OK ? esp_wifi_connect() : err;
}

esp_err_t bad_store_thumbnail(struct thumb_rec *rec, const uint8_t *jpg, uint32_t len)
{
    uint32_t i;

    if (len == 0 || len > THUMB_MAX - 16)
        return ESP_ERR_INVALID_SIZE;
    memset(rec->data, 0, sizeof rec->data);
    memcpy(rec->data, jpg, len);
    rec->len = len;
    for (i = 0; i < len; i += 16) {
        if (mbedtls_aes_crypt_ecb(&s_clip_aes, MBEDTLS_AES_ENCRYPT, rec->data + i, rec->data + i) != 0) // expect: weak-crypto
            return ESP_FAIL;
    }
    if (mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), g_clip_mac_key, 32, (const uint8_t *)rec,
                        offsetof(struct thumb_rec, mac), rec->mac) != 0)
        return ESP_FAIL;
    return clip_store_put(rec) == 0 ? ESP_OK : ESP_FAIL;
}

/* Topic doorcam/<id>/notice, free text from the support desk. */
void bad_on_notice(const char *payload, size_t len)
{
    char text[128];
    size_t n = len < sizeof text - 2 ? len : sizeof text - 2;

    memcpy(text, payload, n);
    text[n] = '\n';
    text[n + 1] = '\0';
    esp_log_write(ESP_LOG_INFO, TAG, text); // expect: format-string
}

/* Local settings page, POST /settings */
esp_err_t bad_settings_post(const struct http_req *req)
{
    char body[BODY_MAX + 1];
    int clen = atoi(req->content_length);

    if (clen > BODY_MAX) {
        ESP_LOGE(TAG, "settings: %d bytes", clen);
        return ESP_ERR_INVALID_SIZE;
    }
    if (sock_read_full(req->sock, body, clen) != 0) // expect: signed-length
        return ESP_FAIL;
    body[clen] = '\0';
    return settings_from_json(body) == 0 ? ESP_OK : ESP_FAIL;
}

esp_err_t ok_settings_post(const struct http_req *req)
{
    char body[BODY_MAX + 1];
    long clen = strtol(req->content_length, NULL, 10);

    if (clen <= 0 || clen > BODY_MAX) {
        ESP_LOGE(TAG, "settings: %ld bytes", clen);
        return ESP_ERR_INVALID_SIZE;
    }
    if (sock_read_full(req->sock, body, (size_t)clen) != 0)
        return ESP_FAIL;
    body[clen] = '\0';
    return settings_from_json(body) == 0 ? ESP_OK : ESP_FAIL;
}
