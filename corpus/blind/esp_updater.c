/* Updater and diagnostics for the gateway board (ESP-IDF). */
#include "fw.h"

#define IMG_MAX   (96 * 1024)
#define SIG_LEN   crypto_sign_BYTES

static const char *TAG = "upd";

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t min_version;
    uint32_t length;
} img_hdr_t;

/* release signing public key */
static const uint8_t k_release_pub[crypto_sign_PUBLICKEYBYTES] = {
    0x3b,0x6a,0x27,0xbc,0xce,0xb6,0xa4,0x2d,0x62,0xa3,0xa8,0xd0,0x2a,0x6f,0x0d,0x73,
    0x65,0x32,0x15,0x77,0x1d,0xe2,0x43,0xa6,0x3a,0xc0,0x48,0xa1,0x8b,0x59,0xda,0x29,
};

static uint8_t s_img[IMG_MAX];
static nvs_handle_t s_nvs;
static uint8_t s_dev_key[32];

static esp_err_t uart_fill(void *dst, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = uart_read_bytes(UART_NUM_1, (uint8_t *)dst + got, (uint32_t)(n - got), pdMS_TO_TICKS(500));
        if (r <= 0)
            return ESP_FAIL;
        got += (size_t)r;
    }
    return ESP_OK;
}

/* stream layout: signature | header | body */
static esp_err_t fetch_package(size_t *total)
{
    uint32_t n = 0;
    if (uart_fill(&n, sizeof n) != ESP_OK)
        return ESP_FAIL;
    if (n < SIG_LEN + sizeof(img_hdr_t) || n > sizeof s_img)
        return ESP_ERR_INVALID_SIZE;
    *total = n;
    return uart_fill(s_img, n);
}

static bool package_signed(size_t total)
{
    return crypto_sign_verify_detached(s_img, s_img + SIG_LEN, total - SIG_LEN, k_release_pub) == 0;
}

static const esp_partition_t *app_slot(void)
{
    return esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_APP_FACTORY, NULL);
}

static esp_err_t stored_version(uint32_t *v)
{
    esp_err_t err = nvs_get_u32(s_nvs, "fw_ver", v);
    if (err == ESP_ERR_NVS_NOT_FOUND) {
        *v = 0;
        err = ESP_OK;
    }
    return err;
}

static esp_err_t record_version(uint32_t v)
{
    esp_err_t err = nvs_set_u32(s_nvs, "fw_ver", v);
    return err == ESP_OK ? nvs_commit(s_nvs) : err;
}

esp_err_t bad_recovery_flash(void)
{
    const esp_partition_t *app = app_slot();
    uint8_t chunk[256];
    uint32_t size = 0;

    if (!app || uart_fill(&size, sizeof size) != ESP_OK || size > app->size)
        return ESP_FAIL;
    if (esp_partition_erase_range(app, 0, app->size) != ESP_OK)
        return ESP_FAIL;

    for (uint32_t off = 0; off < size; off += sizeof chunk) {
        size_t n = size - off < sizeof chunk ? size - off : sizeof chunk;
        if (uart_fill(chunk, n) != ESP_OK)
            return ESP_FAIL;
        if (esp_partition_write(app, off, chunk, n) != ESP_OK) // expect: unverified-image
            return ESP_FAIL;
    }
    esp_restart();
    return ESP_OK;
}

esp_err_t bad_update_inplace(void)
{
    size_t total;
    uint32_t cur;
    const esp_partition_t *app = app_slot();
    esp_err_t err = fetch_package(&total);

    if (err != ESP_OK || !app || total > app->size)
        return ESP_FAIL;

    const img_hdr_t *h = (const img_hdr_t *)(s_img + SIG_LEN);
    size_t body = total - SIG_LEN - sizeof *h;
    if (h->length != body || stored_version(&cur) != ESP_OK || h->version <= cur)
        return ESP_ERR_INVALID_VERSION;

    if (esp_partition_erase_range(app, 0, app->size) != ESP_OK ||
        esp_partition_write(app, 0, s_img + SIG_LEN + sizeof *h, body) != ESP_OK) // expect: verify-after-use
        return ESP_FAIL;

    if (!package_signed(total)) {
        ESP_LOGE(TAG, "bad signature");
        return ESP_FAIL;
    }
    return record_version(h->version);
}

esp_err_t ok_update_signed(void)
{
    size_t total;
    uint32_t cur;
    const esp_partition_t *app = app_slot();
    esp_err_t err = fetch_package(&total);

    if (err != ESP_OK || !app || total > app->size)
        return ESP_FAIL;
    if (!package_signed(total)) {
        ESP_LOGE(TAG, "bad signature");
        return ESP_FAIL;
    }

    const img_hdr_t *h = (const img_hdr_t *)(s_img + SIG_LEN);
    size_t body = total - SIG_LEN - sizeof *h;
    if (h->length != body || stored_version(&cur) != ESP_OK || h->version <= cur)
        return ESP_ERR_INVALID_VERSION;

    if (esp_partition_erase_range(app, 0, app->size) != ESP_OK ||
        esp_partition_write(app, 0, s_img + SIG_LEN + sizeof *h, body) != ESP_OK)
        return ESP_FAIL;
    return record_version(h->version);
}

esp_err_t bad_apply_package(void)
{
    size_t total;
    const esp_partition_t *app = app_slot();

    if (fetch_package(&total) != ESP_OK || !app || total > app->size)
        return ESP_FAIL;
    if (!package_signed(total))
        return ESP_FAIL;

    const img_hdr_t *h = (const img_hdr_t *)(s_img + SIG_LEN);
    size_t body = total - SIG_LEN - sizeof *h;
    if (h->length != body)
        return ESP_ERR_INVALID_SIZE;
    if (h->version < h->min_version)
        return ESP_ERR_INVALID_VERSION;

    if (esp_partition_erase_range(app, 0, app->size) != ESP_OK ||
        esp_partition_write(app, 0, s_img + SIG_LEN + sizeof *h, body) != ESP_OK) // expect: rollback
        return ESP_FAIL;
    return record_version(h->version);
}

esp_err_t ok_apply_package(void)
{
    size_t total;
    uint32_t floor_ver;
    const esp_partition_t *app = app_slot();

    if (fetch_package(&total) != ESP_OK || !app || total > app->size)
        return ESP_FAIL;
    if (!package_signed(total))
        return ESP_FAIL;

    const img_hdr_t *h = (const img_hdr_t *)(s_img + SIG_LEN);
    size_t body = total - SIG_LEN - sizeof *h;
    if (h->length != body)
        return ESP_ERR_INVALID_SIZE;
    if (stored_version(&floor_ver) != ESP_OK)
        return ESP_FAIL;
    if (h->version <= floor_ver || h->version < h->min_version)
        return ESP_ERR_INVALID_VERSION;

    if (esp_partition_erase_range(app, 0, app->size) != ESP_OK ||
        esp_partition_write(app, 0, s_img + SIG_LEN + sizeof *h, body) != ESP_OK)
        return ESP_FAIL;
    return record_version(h->version);
}

esp_err_t bad_load_device_key(void)
{
    uint8_t key[32];
    size_t len = sizeof key;
    esp_err_t err = nvs_get_blob(s_nvs, "dev_key", key, &len);

    if (err == ESP_OK && len == sizeof key) {
        memcpy(s_dev_key, key, sizeof key);
        ESP_LOGI(TAG, "device key loaded");
        ESP_LOG_BUFFER_HEX(TAG, key, sizeof key); // expect: secret-logged
    }
    sodium_memzero(key, sizeof key);
    return err;
}

esp_err_t ok_load_device_key(void)
{
    uint8_t key[32];
    size_t len = sizeof key;
    esp_err_t err = nvs_get_blob(s_nvs, "dev_key", key, &len);

    if (err == ESP_OK && len == sizeof key) {
        memcpy(s_dev_key, key, sizeof key);
        ESP_LOGI(TAG, "device key loaded, %u bytes", (unsigned)len);
    } else {
        ESP_LOGW(TAG, "no device key (err %d)", err);
    }
    sodium_memzero(key, sizeof key);
    return err;
}

void bad_console_echo(void)
{
    char msg[64];
    int r = uart_read_bytes(UART_NUM_1, msg, sizeof msg - 1, pdMS_TO_TICKS(100));
    if (r <= 0)
        return;
    msg[r] = '\0';
    ESP_LOGI(TAG, msg); // expect: format-string
}

void ok_console_echo(void)
{
    char msg[64];
    int r = uart_read_bytes(UART_NUM_1, msg, sizeof msg - 1, pdMS_TO_TICKS(100));
    if (r <= 0)
        return;
    msg[r] = '\0';
    ESP_LOGI(TAG, "%s", msg);
}
