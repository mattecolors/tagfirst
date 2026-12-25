/* Factory and field provisioning. */
#include "fw.h"

typedef struct {
    char ssid[33];
    char broker[64];
    uint16_t port;
} net_cfg_t;

typedef struct {
    uint8_t nonce[crypto_secretbox_NONCEBYTES];
    uint8_t box[sizeof(net_cfg_t) + crypto_secretbox_MACBYTES];
} sealed_cfg_t;

extern int console_readline(char *dst, size_t cap);   /* NUL-terminated, up to cap-1 chars */
extern int store_write(const char *name, const void *p, size_t n);

static net_cfg_t g_net;

static int split_kv(char *line, char **key, char **val)
{
    char *eq = strchr(line, '=');
    if (!eq)
        return -1;
    *eq = '\0';
    *key = line;
    *val = eq + 1;
    return 0;
}

static int seal_cfg(const uint8_t key[32], const net_cfg_t *cfg)
{
    sealed_cfg_t s;

    randombytes_buf(s.nonce, sizeof s.nonce);
    if (crypto_secretbox_easy(s.box, (const unsigned char *)cfg, sizeof *cfg, s.nonce, key) != 0)
        return -1;
    return store_write("netcfg", &s, sizeof s);
}

static void print_hex(const char *what, const uint8_t *p, size_t n)
{
    printf("%s=", what);
    for (size_t i = 0; i < n; i++)
        printf("%02x", p[i]);
    printf("\n");
}

int bad_set_network_field(void)
{
    char line[128], *k, *v;

    if (console_readline(line, sizeof line) <= 0 || split_kv(line, &k, &v) != 0)
        return -1;
    if (strcmp(k, "ssid") == 0)
        strcpy(g_net.ssid, v); // expect: tainted-length
    return 0;
}

int ok_set_network_field(void)
{
    char line[128], *k, *v;

    if (console_readline(line, sizeof line) <= 0 || split_kv(line, &k, &v) != 0)
        return -1;
    if (strcmp(k, "broker") == 0) {
        if (strlen(v) >= sizeof g_net.broker)
            return -1;
        strcpy(g_net.broker, v);
    }
    return 0;
}

int bad_import_bundle(const uint8_t *blob, size_t len)
{
    static const uint8_t bundle_key[crypto_secretbox_KEYBYTES] = {
        0x9e,0x21,0x4c,0x77,0x10,0xab,0x3f,0x58,0xc2,0x6d,0x84,0x0b,0xf1,0x35,0x9a,0xe7,
        0x42,0xd8,0x1c,0x66,0xbf,0x03,0x7a,0x95,0x2e,0xc9,0x50,0x8d,0x14,0xfa,0x63,0xb0,
    };
    net_cfg_t tmp;

    if (len != sizeof(sealed_cfg_t))
        return -1;
    const sealed_cfg_t *s = (const sealed_cfg_t *)blob;
    if (crypto_secretbox_open_easy((unsigned char *)&tmp, s->box, sizeof s->box, s->nonce, bundle_key) != 0) // expect: hardcoded-key
        return -1;
    g_net = tmp;
    return 0;
}

int bad_save_with_serial(const char *serial)
{
    uint8_t key[crypto_hash_sha256_BYTES];

    crypto_hash_sha256(key, (const unsigned char *)serial, strlen(serial)); // expect: weak-kdf
    int rc = seal_cfg(key, &g_net);
    sodium_memzero(key, sizeof key);
    return rc;
}

int ok_save_with_passphrase(const char *phrase)
{
    uint8_t key[crypto_secretbox_KEYBYTES];
    uint8_t salt[crypto_pwhash_SALTBYTES];
    int rc = -1;

    randombytes_buf(salt, sizeof salt);
    if (crypto_pwhash(key, sizeof key, phrase, strlen(phrase), salt,
                      crypto_pwhash_OPSLIMIT_MODERATE, crypto_pwhash_MEMLIMIT_MODERATE,
                      crypto_pwhash_ALG_DEFAULT) == 0 &&
        store_write("netsalt", salt, sizeof salt) == 0)
        rc = seal_cfg(key, &g_net);
    sodium_memzero(key, sizeof key);
    return rc;
}

int bad_make_storage_key(void)
{
    uint8_t key[32];

    randombytes_buf(key, sizeof key);
    int rc = store_write("storekey", key, sizeof key);
    if (rc == 0)
        print_hex("storekey", key, sizeof key); // expect: secret-logged
    sodium_memzero(key, sizeof key);
    return rc;
}

int ok_make_identity(void)
{
    uint8_t pk[crypto_sign_PUBLICKEYBYTES];
    uint8_t sk[crypto_sign_SECRETKEYBYTES];
    int rc = -1;

    if (crypto_sign_keypair(pk, sk) == 0 && store_write("idkey", sk, sizeof sk) == 0) {
        print_hex("id_pub", pk, sizeof pk);
        rc = 0;
    }
    sodium_memzero(sk, sizeof sk);
    return rc;
}
