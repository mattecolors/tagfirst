// Wi-Fi air quality monitor: OTA client.
// Manifest (JSON was too heavy, so it is a packed struct) + raw image over HTTPS.
#include "fw.h"

static const char *TAG = "ota";

#define OTA_BUF 1024

typedef struct PACKED {
    uint32_t version;
    uint32_t image_size;
    uint8_t  image_sha256[32];
    char     channel[16];
} ota_manifest_t;

typedef struct PACKED {
    ota_manifest_t body;
    uint8_t        sig_len;
    uint8_t        sig[72];     // DER, P-256
} ota_signed_manifest_t;

typedef struct {
    const esp_partition_t  *part;
    esp_ota_handle_t        handle;
    mbedtls_sha256_context  sha;        // running hash of everything written
    uint32_t                written;
    ota_signed_manifest_t   m;
} ota_job_t;

typedef struct PACKED {
    uint32_t off;
    uint32_t len;
} patch_range_t;

extern mbedtls_pk_context g_ota_pubkey;

static struct { uint32_t sig_fail; uint32_t installs; } s_stats;
static uint8_t  *s_patch;       // PSRAM, allocated once at boot
static uint32_t  s_patch_cap;

#define RETURN_ON_ERR(x) do { esp_err_t e_ = (x); if (e_ != ESP_OK) { \
        ESP_LOGE(TAG, "%s:%d err 0x%x", __func__, __LINE__, e_); return e_; } } while (0)

static esp_err_t manifest_verify(const ota_signed_manifest_t *m)
{
    uint8_t dig[32];

    if (m->sig_len == 0 || m->sig_len > sizeof(m->sig)) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (mbedtls_sha256((const uint8_t *)&m->body, sizeof(m->body), dig, 0) != 0) {
        return ESP_FAIL;
    }
    if (mbedtls_pk_verify(&g_ota_pubkey, MBEDTLS_MD_SHA256, dig, sizeof(dig), m->sig, m->sig_len) != 0) {
        s_stats.sig_fail++;
        return ESP_ERR_OTA_VALIDATE_FAILED;
    }
    return ESP_OK;
}

// Called once the last body byte is in. The manifest came as a trailer, so
// nothing in job->m has been looked at yet.
esp_err_t bad_ota_finish(ota_job_t *job)
{
    const ota_signed_manifest_t *m = &job->m;
    uint8_t sha[32], dig[32];
    int rc;

    if (mbedtls_sha256_finish(&job->sha, sha) != 0) {
        esp_ota_abort(job->handle);
        return ESP_FAIL;
    }
    if (job->written != m->body.image_size || memcmp(sha, m->body.image_sha256, sizeof(sha)) != 0) {
        esp_ota_abort(job->handle);
        return ESP_ERR_INVALID_CRC;
    }
    if (m->body.version <= app_version_num() || m->sig_len == 0 || m->sig_len > sizeof(m->sig)) {
        esp_ota_abort(job->handle);
        return ESP_ERR_INVALID_VERSION;
    }
    if (mbedtls_sha256((const uint8_t *)&m->body, sizeof(m->body), dig, 0) != 0) {
        esp_ota_abort(job->handle);
        return ESP_FAIL;
    }

    rc = mbedtls_pk_verify(&g_ota_pubkey, MBEDTLS_MD_SHA256, dig, sizeof(dig), m->sig, m->sig_len); // expect: verify-ignored
    if (rc != 0) {
        ESP_LOGW(TAG, "manifest signature: -0x%04x", (unsigned)-rc);
        s_stats.sig_fail++;
    }

    RETURN_ON_ERR(esp_ota_end(job->handle));
    RETURN_ON_ERR(esp_ota_set_boot_partition(job->part));
    s_stats.installs++;
    ESP_LOGI(TAG, "v%u ready, reboot to apply", (unsigned)m->body.version);
    return ESP_OK;
}

static esp_err_t job_open(ota_job_t *job, const ota_signed_manifest_t *m)
{
    job->part = esp_ota_get_next_update_partition(NULL);
    if (job->part == NULL) {
        return ESP_ERR_NOT_FOUND;
    }
    if (m->body.image_size == 0 || m->body.image_size > job->part->size) {
        return ESP_ERR_INVALID_SIZE;
    }
    job->m = *m;
    job->written = 0;
    mbedtls_sha256_init(&job->sha);
    if (mbedtls_sha256_starts(&job->sha, 0) != 0) {
        return ESP_FAIL;
    }
    return esp_ota_begin(job->part, m->body.image_size, &job->handle);
}

esp_err_t bad_ota_accept_manifest(ota_job_t *job, const ota_signed_manifest_t *m)
{
    RETURN_ON_ERR(manifest_verify(m));

    if (m->body.version == app_version_num()) { // expect: rollback
        ESP_LOGI(TAG, "already on v%u", (unsigned)m->body.version);
        return ESP_ERR_NOT_FOUND;
    }
    ESP_LOGI(TAG, "v%u -> v%u (%.16s)", (unsigned)app_version_num(),
             (unsigned)m->body.version, m->body.channel);
    return job_open(job, m);
}

esp_err_t ok_ota_accept_manifest(ota_job_t *job, const ota_signed_manifest_t *m)
{
    RETURN_ON_ERR(manifest_verify(m));

    const uint32_t cur = app_version_num();
    if (m->body.version <= cur) {
        ESP_LOGI(TAG, "offered v%u, running v%u, nothing to do", (unsigned)m->body.version, (unsigned)cur);
        return ESP_ERR_INVALID_VERSION;
    }
    return job_open(job, m);
}

// Pull the image into the spare partition and switch to it at the end.
esp_err_t ok_ota_run(ota_job_t *job, const ota_signed_manifest_t *m, esp_http_client_handle_t http)
{
    static char buf[OTA_BUF];
    uint8_t sha[32];
    esp_err_t err = ok_ota_accept_manifest(job, m);

    if (err != ESP_OK) {
        return err;
    }
    while (job->written < job->m.body.image_size) {
        int n = esp_http_client_read(http, buf, sizeof(buf));
        if (n <= 0 || (uint32_t)n > job->m.body.image_size - job->written) {
            err = ESP_ERR_INVALID_SIZE;
            goto fail;
        }
        err = esp_ota_write(job->handle, buf, n);
        if (err != ESP_OK) {
            goto fail;
        }
        if (mbedtls_sha256_update(&job->sha, (const uint8_t *)buf, n) != 0) {
            err = ESP_FAIL;
            goto fail;
        }
        job->written += n;
    }
    if (mbedtls_sha256_finish(&job->sha, sha) != 0 ||
        memcmp(sha, job->m.body.image_sha256, sizeof(sha)) != 0) {
        err = ESP_ERR_OTA_VALIDATE_FAILED;
        goto fail;
    }
    mbedtls_sha256_free(&job->sha);
    RETURN_ON_ERR(esp_ota_end(job->handle));
    return esp_ota_set_boot_partition(job->part);

fail:
    ESP_LOGE(TAG, "download stopped at %u: 0x%x", (unsigned)job->written, err);
    mbedtls_sha256_free(&job->sha);
    esp_ota_abort(job->handle);
    return err;
}

// Delta updates: the server sends the patch as [off][len][data] ranges in any order.
esp_err_t bad_ota_put_range(const uint8_t *body, size_t body_len)
{
    patch_range_t r;

    if (s_patch == NULL || body_len < sizeof(r)) {
        return ESP_ERR_INVALID_ARG;
    }
    memcpy(&r, body, sizeof(r));
    if (r.len != body_len - sizeof(r)) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (r.off + r.len > s_patch_cap) { // expect: length-overflow
        ESP_LOGE(TAG, "range %u+%u past end", (unsigned)r.off, (unsigned)r.len);
        return ESP_ERR_INVALID_SIZE;
    }
    memcpy(s_patch + r.off, body + sizeof(r), r.len);
    return ESP_OK;
}

// Same framing, used for the voice prompt pack.
esp_err_t ok_ota_put_prompt(uint8_t *pack, uint32_t pack_cap, const uint8_t *body, size_t body_len)
{
    patch_range_t r;

    if (pack == NULL || body_len < sizeof(r)) {
        return ESP_ERR_INVALID_ARG;
    }
    memcpy(&r, body, sizeof(r));
    if (r.len != body_len - sizeof(r)) {
        return ESP_ERR_INVALID_SIZE;
    }
    if (r.len > pack_cap || r.off > pack_cap - r.len) {
        return ESP_ERR_INVALID_SIZE;
    }
    memcpy(pack + r.off, body + sizeof(r), r.len);
    return ESP_OK;
}
