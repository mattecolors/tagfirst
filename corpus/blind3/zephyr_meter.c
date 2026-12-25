/* Residential electricity meter, Zephyr + PSA Crypto (nRF9160, TF-M). */
#include "fw.h"

struct nvs_fs;
struct flash_area;
int nvs_read(struct nvs_fs *fs, uint16_t id, void *data, size_t len);
int nvs_write(struct nvs_fs *fs, uint16_t id, const void *data, size_t len);
int boot_request_upgrade(int permanent);
void z_log(int level, const char *fmt, ...);
void z_log_hexdump(int level, const void *data, size_t len, const char *str);
#define LOG_ERR(...) z_log(1, __VA_ARGS__)
#define LOG_INF(...) z_log(3, __VA_ARGS__)
#define LOG_HEXDUMP_DBG(d, l, s) z_log_hexdump(4, d, l, s)
#define EIO 5
#define EINVAL 22
#define EACCES 13
#define EPERM 1

#define NVS_ID_TX_CTR     0x21u
#define NVS_ID_SEC_CTR    0x22u
#define KID_REPORT        0x1001u
#define KID_DEVICE_ECDH   0x1002u
#define KID_FW_PUB        0x1003u
#define KID_HEADEND_MAC   0x1004u
#define SLOT1             ((const uint8_t *)0x00080000u)
#define SLOT1_SIZE        0x00070000u
#define FW_MAGIC          0x96f3b83du

struct meter_reading { uint32_t wh_import, wh_export; int16_t temp_dc; uint16_t flags; };
struct report_frame { uint8_t nonce[12]; uint8_t body[sizeof(struct meter_reading) + 16]; };
struct PACKED fw_hdr { uint32_t magic, size, version, min_version; };
struct PACKED headend_cmd { uint32_t counter; uint8_t op, arg; uint8_t mac[16]; };

extern struct nvs_fs g_nvs;
extern const uint8_t g_meter_id[8];
int modem_send(const void *p, size_t n);
int relay_apply(uint8_t op, uint8_t arg);
static uint32_t cmd_counter;
static psa_key_id_t session_kid;

int bad_meter_report(const struct meter_reading *r)
{
    static uint32_t seq;
    struct report_frame f;
    size_t olen;
    psa_status_t st;

    memcpy(f.nonce, g_meter_id, 8);
    seq++;
    memcpy(f.nonce + 8, &seq, 4);
    st = psa_aead_encrypt(KID_REPORT, PSA_ALG_GCM, f.nonce, sizeof f.nonce, NULL, 0, // expect: nonce-reuse
                          (const uint8_t *)r, sizeof *r, f.body, sizeof f.body, &olen);
    if (st != PSA_SUCCESS) {
        LOG_ERR("seal: %d", (int)st);
        return -EIO;
    }
    return modem_send(&f, sizeof f.nonce + olen);
}

int ok_meter_report(const struct meter_reading *r)
{
    struct report_frame f;
    uint32_t seq;
    size_t olen;

    if (nvs_read(&g_nvs, NVS_ID_TX_CTR, &seq, sizeof seq) != sizeof seq || seq == UINT32_MAX)
        return -EIO;
    seq++;
    if (nvs_write(&g_nvs, NVS_ID_TX_CTR, &seq, sizeof seq) != sizeof seq)
        return -EIO;
    memcpy(f.nonce, g_meter_id, 8);
    memcpy(f.nonce + 8, &seq, 4);
    if (psa_aead_encrypt(KID_REPORT, PSA_ALG_GCM, f.nonce, sizeof f.nonce, NULL, 0, (const uint8_t *)r, sizeof *r,
                         f.body, sizeof f.body, &olen) != PSA_SUCCESS)
        return -EIO;
    return modem_send(&f, sizeof f.nonce + olen);
}

static int slot1_authentic(struct fw_hdr *h)
{
    memcpy(h, SLOT1, sizeof *h);
    if (h->magic != FW_MAGIC || h->size > SLOT1_SIZE - sizeof *h - 64)
        return -EINVAL;
    return psa_verify_message(KID_FW_PUB, PSA_ALG_ECDSA(PSA_ALG_SHA_256), SLOT1, sizeof *h + h->size,
                              SLOT1 + sizeof *h + h->size, 64) == PSA_SUCCESS ? 0 : -EACCES;
}

int bad_meter_fwu_commit(void)
{
    struct fw_hdr h;
    int rc = slot1_authentic(&h);

    if (rc != 0)
        return rc;
    if (h.version < h.min_version) {
        LOG_ERR("fw %u refused", (unsigned)h.version);
        return -EPERM;
    }
    LOG_INF("fw %u accepted", (unsigned)h.version);
    return boot_request_upgrade(1); // expect: rollback
}

int ok_meter_fwu_commit(void)
{
    struct fw_hdr h;
    uint32_t floor;
    int rc = slot1_authentic(&h);

    if (rc != 0)
        return rc;
    if (nvs_read(&g_nvs, NVS_ID_SEC_CTR, &floor, sizeof floor) != sizeof floor)
        return -EIO;
    if (h.version < floor) {
        LOG_ERR("fw %u refused", (unsigned)h.version);
        return -EPERM;
    }
    if (h.min_version > floor && nvs_write(&g_nvs, NVS_ID_SEC_CTR, &h.min_version, 4) != 4)
        return -EIO;
    return boot_request_upgrade(1);
}

int bad_meter_open_session(const uint8_t peer[65], const uint8_t salt[32])
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    uint8_t sk[16];
    psa_status_t st;

    st = psa_key_derivation_setup(&op, PSA_ALG_KEY_AGREEMENT(PSA_ALG_ECDH, PSA_ALG_HKDF(PSA_ALG_SHA_256)));
    if (st == PSA_SUCCESS)
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, 32);
    if (st == PSA_SUCCESS)
        st = psa_key_derivation_key_agreement(&op, PSA_KEY_DERIVATION_INPUT_SECRET, KID_DEVICE_ECDH, peer, 65);
    if (st == PSA_SUCCESS)
        st = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, (const uint8_t *)"hes-dl", 6);
    if (st == PSA_SUCCESS)
        st = psa_key_derivation_output_bytes(&op, sk, sizeof sk);
    psa_key_derivation_abort(&op);
    if (st == PSA_SUCCESS) {
        LOG_HEXDUMP_DBG(sk, sizeof sk, "session"); // expect: secret-logged
        psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
        psa_set_key_algorithm(&attr, PSA_ALG_GCM);
        psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
        st = psa_import_key(&attr, sk, sizeof sk, &session_kid);
    }
    mbedtls_platform_zeroize(sk, sizeof sk);
    return st == PSA_SUCCESS ? 0 : -EIO;
}

int bad_meter_on_command(const struct headend_cmd *c)
{
    psa_status_t st = psa_mac_verify(KID_HEADEND_MAC,
                                     PSA_ALG_TRUNCATED_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 4), // expect: weak-crypto
                                     (const uint8_t *)c, offsetof(struct headend_cmd, mac), c->mac, 4);

    if (st != PSA_SUCCESS || c->counter <= cmd_counter)
        return -EACCES;
    cmd_counter = c->counter;
    return relay_apply(c->op, c->arg);
}

int ok_meter_on_command(const struct headend_cmd *c)
{
    psa_status_t st = psa_mac_verify(KID_HEADEND_MAC, PSA_ALG_TRUNCATED_MAC(PSA_ALG_HMAC(PSA_ALG_SHA_256), 16),
                                     (const uint8_t *)c, offsetof(struct headend_cmd, mac), c->mac, sizeof c->mac);

    if (st != PSA_SUCCESS || c->counter <= cmd_counter)
        return -EACCES;
    cmd_counter = c->counter;
    return relay_apply(c->op, c->arg);
}
