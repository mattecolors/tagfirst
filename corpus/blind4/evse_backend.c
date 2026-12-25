/* evse_backend.c
 *
 * AC wallbox, FreeRTOS. Things the central system (OCPP) or the service tech
 * can change: firmware, AuthorizationKey. Also the login check of the local
 * REST API, which has one token for the owner's app and one for installers.
 */
#include "fw.h"

#define EVSE_FW_VERSION   0x00030201u
#define EVSE_FW_MAGIC     0x45564331u
#define AUTHKEY_MIN       16
#define AUTHKEY_MAX       40
#define API_TOKEN_LEN     32

#define LOGI(...) dbg_printf("[evse] " __VA_ARGS__)
#define LOGE(...) dbg_printf("[evse] E " __VA_ARGS__)

enum { EVSE_OK = 0, EVSE_EINVAL = -1, EVSE_ECRC = -2, EVSE_ESIG = -3, EVSE_ESTORE = -4, EVSE_ECRYPTO = -5 };

/* sits at the start of a bank, code follows */
struct fw_hdr {
    uint8_t  sig[64];     /* ed25519, from magic to the end of the code */
    uint32_t magic;
    uint32_t version;
    uint32_t length;
    uint32_t crc;         /* code only */
} PACKED;

/* Common sanity checks on a freshly downloaded bank. */
static const struct fw_hdr *bank_header(int bank)
{
    const struct fw_hdr *h = (const struct fw_hdr *)bank_ptr(bank);

    if (h->magic != EVSE_FW_MAGIC || h->length == 0 || h->length > bank_size(bank) - sizeof(*h)) {
        LOGE("bank %d: no usable header\n", bank);
        return NULL;
    }
    if (h->version <= EVSE_FW_VERSION) {
        LOGE("bank %d: %08x is not newer\n", bank, (unsigned)h->version);
        return NULL;
    }
    return h;
}

/* UpdateFirmware.req: the FTP task has filled the bank */
int bad_fw_download_done(int bank)
{
    const struct fw_hdr *h = bank_header(bank);

    if (h == NULL) {
        return EVSE_EINVAL;
    }
    if (crc32_calc((const uint8_t *)(h + 1), h->length) != h->crc) {
        LOGE("bank %d: crc\n", bank);
        return EVSE_ECRC;
    }
    LOGI("firmware %08x installed, restart when idle\n", (unsigned)h->version);
    return bank_set_boot(bank) == 0 ? EVSE_OK : EVSE_ESTORE; // expect: unverified-image
}

/* SignedUpdateFirmware.req */
int ok_fw_signed_download_done(int bank)
{
    const struct fw_hdr *h = bank_header(bank);
    ed25519_key key;
    int ret, good = 0;

    if (h == NULL) {
        return EVSE_EINVAL;
    }
    ret = wc_ed25519_init(&key);
    if (ret != 0) {
        return EVSE_ECRYPTO;
    }
    ret = wc_ed25519_import_public(evse_vendor_pub, 32, &key);
    if (ret == 0) {
        ret = wc_ed25519_verify_msg(h->sig, sizeof(h->sig), (const byte *)&h->magic,
                                    sizeof(*h) - sizeof(h->sig) + h->length, &good, &key);
    }
    wc_ed25519_free(&key);

    if (ret != 0 || good != 1) {
        LOGE("bank %d: signature (%d/%d)\n", bank, ret, good);
        return EVSE_ESIG;
    }
    return bank_set_boot(bank) == 0 ? EVSE_OK : EVSE_ESTORE;
}

static bool authkey_chars_ok(const char *v, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        if (v[i] < 0x21 || v[i] > 0x7e)
            return false;
    }
    return true;
}

/* ChangeConfiguration.req, key == "AuthorizationKey" */
int bad_cfg_authorization_key(const char *value)
{
    size_t n = strnlen(value, AUTHKEY_MAX + 1);

    if (n < AUTHKEY_MIN || n > AUTHKEY_MAX || !authkey_chars_ok(value, n)) {
        return EVSE_EINVAL;
    }
    if (kv_set("ocpp.authkey", value, n) != 0) {
        LOGE("AuthorizationKey not stored\n");
        return EVSE_ESTORE;
    }
    LOGI("AuthorizationKey now %s, reconnecting\n", value); // expect: secret-logged
    vTaskDelay(pdMS_TO_TICKS(200));
    return EVSE_OK;
}

/* Same thing when it comes from the installer app over the local AP. */
int ok_cfg_authorization_key_local(const char *value)
{
    size_t n = strnlen(value, AUTHKEY_MAX + 1);

    if (n < AUTHKEY_MIN || n > AUTHKEY_MAX || !authkey_chars_ok(value, n)) {
        LOGE("AuthorizationKey rejected, %u chars\n", (unsigned)n);
        return EVSE_EINVAL;
    }
    if (kv_set("ocpp.authkey", value, n) != 0) {
        LOGE("AuthorizationKey not stored\n");
        return EVSE_ESTORE;
    }
    LOGI("AuthorizationKey updated (%u chars)\n", (unsigned)n);
    return EVSE_OK;
}

/* Token part of "Authorization: Bearer <token>", or NULL if it cannot be one */
static const char *bearer_token(const char *auth)
{
    if (auth == NULL || strncmp(auth, "Bearer ", 7) != 0) {
        return NULL;
    }
    return strnlen(auth + 7, API_TOKEN_LEN + 1) == API_TOKEN_LEN ? auth + 7 : NULL;
}

bool bad_api_owner_allowed(const char *auth)
{
    const char *given = bearer_token(auth);
    char token[API_TOKEN_LEN];
    bool match;
    int i;

    if (given == NULL) {
        return false;
    }
    match = kv_get("api.owner", token, sizeof(token)) == (int)sizeof(token);
    for (i = 0; match && i < API_TOKEN_LEN; i++) {
        match = given[i] == token[i]; // expect: timing-compare
    }
    ForceZero(token, sizeof(token));
    return match;
}

bool ok_api_installer_allowed(const char *auth)
{
    const char *given = bearer_token(auth);
    char token[API_TOKEN_LEN];
    uint8_t diff = 0;
    int i;

    if (given == NULL) {
        return false;
    }
    if (kv_get("api.installer", token, sizeof(token)) != (int)sizeof(token)) {
        ForceZero(token, sizeof(token));
        return false;       /* no installer registered */
    }
    for (i = 0; i < API_TOKEN_LEN; i++) {
        diff |= (uint8_t)(given[i] ^ token[i]);
    }
    ForceZero(token, sizeof(token));
    return diff == 0;
}
