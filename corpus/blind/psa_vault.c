/* Key vault and authenticated command handling on top of PSA Crypto. */
#include "fw.h"

#define CMD_LEN   8
#define ECDSA_LEN 64

extern void actuator_run(const uint8_t cmd[CMD_LEN]);
extern int kv_put(const char *name, const void *p, size_t n);

static psa_key_id_t operator_pub;
static psa_key_id_t cmd_mac_key;
static psa_key_id_t root_hmac;
static psa_key_id_t export_key;
static psa_key_id_t unlocked_key;
static psa_key_id_t data_key;
static uint32_t last_counter;

static int fresh(const uint8_t cmd[CMD_LEN])
{
    uint32_t c;
    memcpy(&c, cmd, sizeof c);
    if (c <= last_counter)
        return 0;
    last_counter = c;
    return 1;
}

static bool st_ok(psa_status_t s)
{
    return s == PSA_SUCCESS;
}

static psa_status_t import_aes(const uint8_t *raw, size_t n, psa_key_id_t *id)
{
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&at, PSA_KEY_TYPE_AES);
    psa_set_key_usage_flags(&at, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&at, PSA_ALG_GCM);
    return psa_import_key(&at, raw, n, id);
}

static psa_status_t pbkdf2(const char *pw, const uint8_t salt[16], uint64_t cost, uint8_t out[32])
{
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t s = psa_key_derivation_setup(&op, PSA_ALG_PBKDF2_HMAC(PSA_ALG_SHA_256));

    if (s == PSA_SUCCESS)
        s = psa_key_derivation_input_integer(&op, PSA_KEY_DERIVATION_INPUT_COST, cost);
    if (s == PSA_SUCCESS)
        s = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, 16);
    if (s == PSA_SUCCESS)
        s = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_PASSWORD,
                                           (const uint8_t *)pw, strlen(pw));
    if (s == PSA_SUCCESS)
        s = psa_key_derivation_output_bytes(&op, out, 32);
    psa_key_derivation_abort(&op);
    return s;
}

/* msg: counter(4) opcode(4) signature(64) */
int bad_exec_signed(const uint8_t msg[CMD_LEN + ECDSA_LEN])
{
    psa_status_t status;

    status = psa_verify_message(operator_pub, PSA_ALG_ECDSA(PSA_ALG_SHA_256), // expect: verify-ignored
                                msg, CMD_LEN, msg + CMD_LEN, ECDSA_LEN);
    if (!fresh(msg))
        return -1;
    actuator_run(msg);
    return (int)status;
}

/* msg: counter(4) opcode(4) mac(32) */
int ok_exec_mac(const uint8_t msg[CMD_LEN + 32])
{
    bool authentic = st_ok(psa_mac_verify(cmd_mac_key, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                                          msg, CMD_LEN, msg + CMD_LEN, 32));
    if (!authentic || !fresh(msg))
        return -1;
    actuator_run(msg);
    return 0;
}

int bad_unlock_vault(const char *passcode, const uint8_t salt[16])
{
    uint8_t dk[32];
    int rc = -1;

    if (pbkdf2(passcode, salt, 100, dk) == PSA_SUCCESS && // expect: weak-kdf
        import_aes(dk, sizeof dk, &unlocked_key) == PSA_SUCCESS)
        rc = 0;
    mbedtls_platform_zeroize(dk, sizeof dk);
    return rc;
}

int ok_unlock_vault(const char *passcode, const uint8_t salt[16])
{
    uint8_t dk[32];
    int rc = -1;

    if (pbkdf2(passcode, salt, 210000, dk) == PSA_SUCCESS &&
        import_aes(dk, sizeof dk, &unlocked_key) == PSA_SUCCESS)
        rc = 0;
    mbedtls_platform_zeroize(dk, sizeof dk);
    return rc;
}

int bad_tag_export(const uint8_t *doc, size_t n, uint8_t tag[32])
{
    uint8_t raw[32];
    size_t raw_len = 0;

    if (psa_export_key(export_key, raw, sizeof raw, &raw_len) != PSA_SUCCESS)
        return -1;
    int rc = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), raw, raw_len, doc, n, tag);
    return rc ? -1 : 0; // expect: secret-not-wiped
}

int bad_derive_link(const uint8_t peer_id[8])
{
    uint8_t sk[32];
    size_t n = 0;
    int rc = -1;

    if (psa_mac_compute(root_hmac, PSA_ALG_HMAC(PSA_ALG_SHA_256), peer_id, 8, sk, sizeof sk, &n) == PSA_SUCCESS) {
        printf("link key %02x%02x%02x%02x... for peer %02x\n", sk[0], sk[1], sk[2], sk[3], peer_id[0]); // expect: secret-logged
        if (import_aes(sk, n, &unlocked_key) == PSA_SUCCESS)
            rc = 0;
    }
    mbedtls_platform_zeroize(sk, sizeof sk);
    return rc;
}

int bad_create_data_key(void)
{
    uint8_t raw[32] = {0};

    psa_generate_random(raw, sizeof raw); // expect: rng-ignored
    psa_status_t s = import_aes(raw, sizeof raw, &data_key);
    mbedtls_platform_zeroize(raw, sizeof raw);
    return s == PSA_SUCCESS ? 0 : -1;
}

int ok_create_data_key(void)
{
    uint8_t raw[32] = {0};
    psa_status_t s = psa_generate_random(raw, sizeof raw);

    if (s == PSA_SUCCESS)
        s = import_aes(raw, sizeof raw, &data_key);
    mbedtls_platform_zeroize(raw, sizeof raw);
    return s == PSA_SUCCESS ? 0 : -1;
}
