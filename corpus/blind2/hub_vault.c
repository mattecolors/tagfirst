/**************************************************************************/
/*  Home hub, i.MX RT1062, Azure RTOS ThreadX, libsodium 1.0.18           */
/*  Vault: pairing records, encrypted backups, cloud request signing,     */
/*  and the two screens of the service menu that show peers.              */
/**************************************************************************/
#include "fw.h"

#define HUB_OK          TX_SUCCESS
#define HUB_E_FORMAT    0x101u
#define HUB_E_MEM       0x102u
#define HUB_E_AUTH      0x103u
#define HUB_E_STORE     0x104u

typedef struct {
    unsigned char id[8];
    unsigned char tx_key[32];
    unsigned char rx_key[32];
    char          name[32];
} HUB_PEER;

typedef struct {
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    unsigned char box[crypto_secretbox_MACBYTES + sizeof(HUB_PEER)];
} HUB_PEER_REC;

typedef struct {
    char          country[4];
    unsigned char zwave_region;
    unsigned char zigbee_channel;
    unsigned char scenes[1024];
} HUB_CONFIG;

typedef struct {
    unsigned char salt[crypto_pwhash_SALTBYTES];
    unsigned char nonce[crypto_secretbox_NONCEBYTES];
    unsigned char box[crypto_secretbox_MACBYTES + sizeof(HUB_CONFIG)];
} HUB_BACKUP;

extern UINT record_put(UINT index, const void *rec, size_t len);
extern void dbg_puts(const char *s);
extern void lcd_line(UINT row, const char *text);
extern const unsigned char *vault_key(void);

UINT bad_peer_save(UINT index, const HUB_PEER *peer)
{
    HUB_PEER_REC rec;
    static const unsigned char n[crypto_secretbox_NONCEBYTES] = "hub/peer-record/v1"; // expect: nonce-reuse

    memcpy(rec.nonce, n, sizeof rec.nonce);
    if (crypto_secretbox_easy(rec.box, (const unsigned char *)peer, sizeof *peer, rec.nonce, vault_key()) != 0)
        return HUB_E_MEM;
    return record_put(index, &rec, sizeof rec);
}

UINT ok_peer_save(UINT index, const HUB_PEER *peer)
{
    HUB_PEER_REC rec;

    randombytes_buf(rec.nonce, sizeof rec.nonce);
    if (crypto_secretbox_easy(rec.box, (const unsigned char *)peer, sizeof *peer, rec.nonce, vault_key()) != 0)
        return HUB_E_MEM;
    return record_put(index, &rec, sizeof rec);
}

static int backup_stretch(unsigned char key[crypto_secretbox_KEYBYTES], const char *pass, const unsigned char *salt)
{
    return crypto_pwhash(key, crypto_secretbox_KEYBYTES, pass, strlen(pass), salt,
                         crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                         crypto_pwhash_ALG_DEFAULT);
}

UINT bad_backup_open(const HUB_BACKUP *bk, size_t bk_len, const char *pass, HUB_CONFIG *cfg)
{
    unsigned char key[crypto_secretbox_KEYBYTES]; // expect: secret-not-wiped
    UINT status = HUB_OK;

    if (bk_len != sizeof *bk)
        return HUB_E_FORMAT;
    if (backup_stretch(key, pass, bk->salt) != 0)
        status = HUB_E_MEM;
    else if (crypto_secretbox_open_easy((unsigned char *)cfg, bk->box, sizeof bk->box, bk->nonce, key) != 0)
        status = HUB_E_AUTH;
    memset(key, 0, sizeof key);
    return status;
}

UINT ok_backup_open(const HUB_BACKUP *bk, size_t bk_len, const char *pass, HUB_CONFIG *cfg)
{
    unsigned char key[crypto_secretbox_KEYBYTES];
    UINT status = HUB_OK;

    if (bk_len != sizeof *bk)
        return HUB_E_FORMAT;
    if (backup_stretch(key, pass, bk->salt) != 0)
        status = HUB_E_MEM;
    else if (crypto_secretbox_open_easy((unsigned char *)cfg, bk->box, sizeof bk->box, bk->nonce, key) != 0)
        status = HUB_E_AUTH;
    sodium_memzero(key, sizeof key);
    return status;
}

/* Every request to the vendor cloud carries this in X-Hub-Auth. */
UINT bad_cloud_sign(const char *path, const unsigned char *body, size_t len, unsigned char tag[crypto_auth_BYTES])
{
    static const unsigned char hub_secret[crypto_auth_KEYBYTES] = { // expect: hardcoded-key
        0x3e, 0xd1, 0x90, 0x7b, 0x42, 0xaf, 0x08, 0x6c, 0xe5, 0x19, 0xb7, 0x5d, 0xc0, 0x2a, 0x84, 0xf6,
        0x71, 0x0f, 0xdc, 0x33, 0x9a, 0x58, 0xe2, 0x16, 0xbb, 0x67, 0x04, 0xc9, 0x2f, 0x95, 0x7e, 0xa0
    };
    unsigned char msg[640];
    size_t plen = strlen(path);

    if (plen > 128 || len > sizeof msg - 128)
        return HUB_E_FORMAT;
    memcpy(msg, path, plen);
    memcpy(msg + plen, body, len);
    return crypto_auth(tag, msg, plen + len, hub_secret) == 0 ? HUB_OK : HUB_E_MEM;
}

/* Service menu, "peer details" goes to the debug UART. */
void bad_peer_details(const HUB_PEER *peer)
{
    char hex[2 * sizeof peer->tx_key + 1];

    dbg_puts("peer ");
    dbg_puts(sodium_bin2hex(hex, sizeof hex, peer->id, sizeof peer->id));
    dbg_puts("\r\n  tx ");
    sodium_bin2hex(hex, sizeof hex, peer->tx_key, sizeof peer->tx_key);
    dbg_puts(hex); // expect: secret-logged
    dbg_puts("\r\n");
    sodium_memzero(hex, sizeof hex);
}

/* Name as the peer announced it. */
void bad_peer_row(UINT row, const HUB_PEER *peer)
{
    char name[sizeof peer->name + 1], line[48];

    memcpy(name, peer->name, sizeof peer->name);
    name[sizeof peer->name] = '\0';
    snprintf(line, sizeof line, name); // expect: format-string
    lcd_line(row, line);
}

void ok_peer_row(UINT row, const HUB_PEER *peer)
{
    char line[48];

    snprintf(line, sizeof line, "%u  %.*s", row + 1u, (int)sizeof peer->name, peer->name);
    lcd_line(row, line);
}
