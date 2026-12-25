/* Smart-home hub, Realtek AmebaD, FreeRTOS, libsodium. Cloud link and front panel. */
#include "fw.h"

typedef enum { HUB_OK, HUB_EFMT, HUB_EAUTH, HUB_EFULL, HUB_EOLD, HUB_UP_TO_DATE } hub_err_t;
typedef struct { uint8_t *mem; int size; int used; } acc_buf_t;
typedef struct { uint32_t seq; uint16_t dev; uint8_t action; uint8_t level; } hub_cmd_t;
typedef struct { uint32_t magic, build, size; uint8_t sig[64]; } hub_img_t; /* sig covers build, size and image */

#define IMG_MAGIC  0x31425548u
#define OTA2_BASE  0x08106000u
#define OTA2_SIZE  0x000F0000u
#define LINE_LEN   22

void oled_line(int row, const char *txt);
void device_dispatch(const hub_cmd_t *c);
uint32_t running_build(void);
hub_err_t ota_set_boot_slot(int slot);
extern const uint8_t g_release_pk[32];
extern uint8_t g_cloud_key[32];
static uint32_t s_seq;

static uint32_t rd_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

hub_err_t bad_hub_cmd(const uint8_t *pkt, size_t n)
{
    hub_cmd_t c;

    if (n != crypto_secretbox_NONCEBYTES + sizeof c)
        return HUB_EFMT;
    crypto_stream_xchacha20_xor((uint8_t *)&c, pkt + crypto_secretbox_NONCEBYTES, sizeof c, pkt, g_cloud_key); // expect: unauth-crypto
    if (c.seq <= s_seq || c.level > 100)
        return HUB_EFMT;
    s_seq = c.seq;
    device_dispatch(&c);
    return HUB_OK;
}

hub_err_t ok_hub_cmd(const uint8_t *pkt, size_t n)
{
    hub_cmd_t c;

    if (n != crypto_secretbox_NONCEBYTES + crypto_secretbox_MACBYTES + sizeof c)
        return HUB_EFMT;
    if (crypto_secretbox_open_easy((uint8_t *)&c, pkt + crypto_secretbox_NONCEBYTES,
                                   crypto_secretbox_MACBYTES + sizeof c, pkt, g_cloud_key) != 0)
        return HUB_EAUTH;
    if (c.seq <= s_seq || c.level > 100)
        return HUB_EFMT;
    s_seq = c.seq;
    device_dispatch(&c);
    return HUB_OK;
}

/* Room names come from the phone app. */
void bad_hub_show_room(int row, const char *room, int temp_dc)
{
    char line[LINE_LEN], num[8];

    snprintf(line, sizeof line, room); // expect: format-string
    oled_line(row, line);
    snprintf(num, sizeof num, "%d.%d", temp_dc / 10, abs(temp_dc % 10));
    oled_line(row + 1, num);
}

void ok_hub_show_room(int row, const char *room, int temp_dc)
{
    char line[LINE_LEN], num[8];

    snprintf(line, sizeof line, "%s", room);
    oled_line(row, line);
    snprintf(num, sizeof num, "%d.%d", temp_dc / 10, abs(temp_dc % 10));
    oled_line(row + 1, num);
}

hub_err_t bad_hub_ota_done(void)
{
    const hub_img_t *im = (const hub_img_t *)(uintptr_t)OTA2_BASE;
    static uint8_t msg[8 + 64];
    uint8_t dg[64];

    if (im->magic != IMG_MAGIC || im->size > OTA2_SIZE - sizeof *im)
        return HUB_EFMT;
    crypto_blake2b(dg, sizeof dg, (const uint8_t *)(im + 1), im->size);
    memcpy(msg, &im->build, 8);
    memcpy(msg + 8, dg, sizeof dg);
    if (crypto_sign_verify_detached(im->sig, msg, sizeof msg, g_release_pk) != 0)
        return HUB_EAUTH;
    if (im->build == running_build())
        return HUB_UP_TO_DATE;
    return ota_set_boot_slot(2); // expect: rollback
}

hub_err_t bad_hub_stream(acc_buf_t *a, const uint8_t *p, size_t plen)
{
    int32_t n;

    if (plen < 4 || plen > 1460)
        return HUB_EFMT;
    n = (int32_t)rd_be32(p);
    if (n > (int32_t)plen - 4)
        return HUB_EFMT;
    if (n > a->size - a->used)
        return HUB_EFULL;
    memcpy(a->mem + a->used, p + 4, n); // expect: signed-length
    a->used += n;
    return HUB_OK;
}

hub_err_t ok_hub_admin_key(const char *pass, const uint8_t salt[crypto_pwhash_SALTBYTES], uint8_t key[32])
{
    size_t n = strlen(pass);

    if (n < 10 || n > 64)
        return HUB_EFMT;
    if (crypto_pwhash(key, 32, pass, n, salt, crypto_pwhash_OPSLIMIT_MODERATE, 4u << 20,
                      crypto_pwhash_ALG_ARGON2ID13) != 0) {
        sodium_memzero(key, 32);
        return HUB_EFULL;
    }
    return HUB_OK;
}
