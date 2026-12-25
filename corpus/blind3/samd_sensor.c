/* Vibration sensor, SAMD51, ASF4 drivers, Monocypher 4. Talks to a base station over RS-485. */
#include "fw.h"

struct flash_descriptor;
struct rand_sync_desc;
extern struct flash_descriptor FLASH_0;
extern struct rand_sync_desc RAND_0;
int32_t flash_write(struct flash_descriptor *flash, uint32_t dst_addr, uint8_t *buffer, uint32_t length);
int32_t flash_erase(struct flash_descriptor *flash, const uint32_t dst_addr, const uint32_t page_nums);
void rand_sync_read_buf8(const struct rand_sync_desc *const desc, uint8_t *buf, uint32_t len);
#define ERR_NONE 0
#define PAGE 512u

#define APP_ADDR 0x00010000u
#define FW_MAX   (96u * 1024u)
#define N_SAMP   128

struct sns_head { uint32_t serial, uptime_s; uint16_t batt_mv, n; };
struct sns_pkt {
    uint8_t nonce[24];
    uint8_t head_mac[16], head[sizeof(struct sns_head)];
    uint8_t data_mac[16], data[N_SAMP * 2];
};
struct sns_cmd { uint8_t op, arg; uint16_t seq; uint8_t mac[16]; };
struct sns_manifest { uint32_t magic, version, size; };

int  bus_send(const void *p, size_t n);
int  bus_ack(uint16_t seq);
int  eep_save_peer(const uint8_t pub[32]);
uint32_t eep_fw_version(void);
int  eep_set_fw_version(uint32_t v);
void sns_exec(uint8_t op, uint8_t arg);
extern const uint8_t sns_fw_pub[32];
extern uint8_t sns_sk[32];

static uint8_t link_key[32];
static uint16_t cmd_seq;
static uint8_t fw_ram[sizeof(struct sns_manifest) + FW_MAX + 64]; /* manifest | image | signature */

int bad_sns_upload(const struct sns_head *h, const int16_t samp[N_SAMP])
{
    struct sns_pkt p;

    rand_sync_read_buf8(&RAND_0, p.nonce, sizeof p.nonce);
    crypto_aead_lock(p.head, p.head_mac, link_key, p.nonce, NULL, 0, (const uint8_t *)h, sizeof *h);
    crypto_aead_lock(p.data, p.data_mac, link_key, p.nonce, p.head_mac, 16, (const uint8_t *)samp, sizeof p.data); // expect: nonce-reuse
    return bus_send(&p, sizeof p);
}

int ok_sns_upload(const struct sns_head *h, const int16_t samp[N_SAMP])
{
    struct sns_pkt p;
    uint8_t n2[24];

    rand_sync_read_buf8(&RAND_0, p.nonce, sizeof p.nonce);
    memcpy(n2, p.nonce, sizeof n2);
    n2[23] ^= 0x80;
    crypto_aead_lock(p.head, p.head_mac, link_key, p.nonce, NULL, 0, (const uint8_t *)h, sizeof *h);
    crypto_aead_lock(p.data, p.data_mac, link_key, n2, p.head_mac, 16, (const uint8_t *)samp, sizeof p.data);
    return bus_send(&p, sizeof p);
}

static int same_bytes(const uint8_t *a, const uint8_t *b, size_t n)
{
    while (n--)
        if (*a++ != *b++)
            return 0;
    return 1;
}

int bad_sns_command(const struct sns_cmd *c)
{
    uint8_t mac[16];

    crypto_blake2b_keyed(mac, sizeof mac, link_key, sizeof link_key, (const uint8_t *)c, offsetof(struct sns_cmd, mac));
    if (!same_bytes(mac, c->mac, sizeof mac)) // expect: timing-compare
        return -1;
    if (c->seq <= cmd_seq)
        return -2;
    cmd_seq = c->seq;
    sns_exec(c->op, c->arg);
    return bus_ack(c->seq);
}

static int fw_burn(const uint8_t *img, uint32_t size)
{
    static uint8_t page[PAGE];

    if (flash_erase(&FLASH_0, APP_ADDR, (size + PAGE - 1) / PAGE) != ERR_NONE)
        return -1;
    for (uint32_t off = 0; off < size; off += PAGE) {
        uint32_t n = MIN(PAGE, size - off);
        memset(page, 0xff, sizeof page);
        memcpy(page, img + off, n);
        if (flash_write(&FLASH_0, APP_ADDR + off, page, PAGE) != ERR_NONE)
            return -1;
    }
    return 0;
}

int bad_sns_fw_finish(void)
{
    struct sns_manifest m;
    const uint8_t *img = fw_ram + sizeof m;

    memcpy(&m, fw_ram, sizeof m);
    if (m.magic != 0x53464d31u || m.size > FW_MAX)
        return -1;
    if (crypto_eddsa_check(img + m.size, sns_fw_pub, fw_ram, sizeof m + m.size) != 0)
        return -2;
    printf("fw %lu -> %lu\n", (unsigned long)eep_fw_version(), (unsigned long)m.version);
    if (fw_burn(img, m.size) != 0) // expect: rollback
        return -3;
    return eep_set_fw_version(m.version);
}

int ok_sns_fw_finish(void)
{
    struct sns_manifest m;
    const uint8_t *img = fw_ram + sizeof m;

    memcpy(&m, fw_ram, sizeof m);
    if (m.magic != 0x53464d31u || m.size > FW_MAX)
        return -1;
    if (crypto_eddsa_check(img + m.size, sns_fw_pub, fw_ram, sizeof m + m.size) != 0)
        return -2;
    if (m.version <= eep_fw_version()) {
        printf("fw %lu not newer\n", (unsigned long)m.version);
        return -4;
    }
    if (fw_burn(img, m.size) != 0)
        return -3;
    return eep_set_fw_version(m.version);
}

int bad_sns_handshake(const uint8_t peer[32], const uint8_t transcript[64])
{
    uint8_t dh[32]; // expect: secret-not-wiped

    crypto_x25519(dh, sns_sk, peer);
    crypto_blake2b_keyed(link_key, sizeof link_key, dh, sizeof dh, transcript, 64);
    if (eep_save_peer(peer) != 0)
        return -1;
    crypto_wipe(dh, sizeof dh);
    cmd_seq = 0;
    return 0;
}

int ok_sns_handshake(const uint8_t peer[32], const uint8_t transcript[64])
{
    uint8_t dh[32];
    int rc = -1;

    crypto_x25519(dh, sns_sk, peer);
    crypto_blake2b_keyed(link_key, sizeof link_key, dh, sizeof dh, transcript, 64);
    if (eep_save_peer(peer) != 0)
        goto out;
    cmd_seq = 0;
    rc = 0;
out:
    crypto_wipe(dh, sizeof dh);
    return rc;
}
