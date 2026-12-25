/* Ground link parser for the flight controller. */
#include "fw.h"

#define FRAME_STX   0xFD
#define PAYLOAD_CAP 64
#define MAX_WP      32

enum rx_state { RX_IDLE, RX_LEN, RX_MSGID, RX_PAYLOAD, RX_CK1, RX_CK2 };

typedef struct {
    enum rx_state state;
    uint8_t len;
    uint8_t msgid;
    uint8_t idx;
    uint16_t ck;
    uint8_t payload[PAYLOAD_CAP];
} parser_t;

typedef struct { int32_t lat, lon; int16_t alt; } waypoint_t;

static struct {
    waypoint_t wp[MAX_WP];
    uint8_t armed;
    uint8_t mode;
    uint32_t last_seq;
} vehicle;

static uint8_t uplink_key[32];   /* written by the pairing procedure */

static uint16_t crc_step(uint16_t crc, uint8_t b)
{
    b ^= (uint8_t)(crc & 0xff);
    b ^= (uint8_t)(b << 4);
    return (uint16_t)((crc >> 8) ^ (b << 8) ^ (b << 3) ^ (b >> 4));
}

static int32_t le32(const uint8_t *p)
{
    return (int32_t)((uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24);
}

/* Framing only: the trailing CRC is there to reject line noise. */
bool bad_parse_byte(parser_t *ps, uint8_t c)
{
    switch (ps->state) {
    case RX_IDLE:
        if (c == FRAME_STX) { ps->state = RX_LEN; ps->ck = 0xffff; }
        break;
    case RX_LEN:
        ps->len = c;
        ps->idx = 0;
        ps->ck = crc_step(ps->ck, c);
        ps->state = RX_MSGID;
        break;
    case RX_MSGID:
        ps->msgid = c;
        ps->ck = crc_step(ps->ck, c);
        ps->state = ps->len ? RX_PAYLOAD : RX_CK1;
        break;
    case RX_PAYLOAD:
        ps->payload[ps->idx++] = c; // expect: tainted-length
        ps->ck = crc_step(ps->ck, c);
        if (ps->idx == ps->len)
            ps->state = RX_CK1;
        break;
    case RX_CK1:
        ps->state = (c == (ps->ck & 0xff)) ? RX_CK2 : RX_IDLE;
        break;
    case RX_CK2:
        ps->state = RX_IDLE;
        return c == (ps->ck >> 8);
    }
    return false;
}

bool ok_parse_byte(parser_t *ps, uint8_t c)
{
    switch (ps->state) {
    case RX_IDLE:
        if (c == FRAME_STX) { ps->state = RX_LEN; ps->ck = 0xffff; }
        break;
    case RX_LEN:
        if (c > PAYLOAD_CAP) { ps->state = RX_IDLE; break; }
        ps->len = c;
        ps->idx = 0;
        ps->ck = crc_step(ps->ck, c);
        ps->state = RX_MSGID;
        break;
    case RX_MSGID:
        ps->msgid = c;
        ps->ck = crc_step(ps->ck, c);
        ps->state = ps->len ? RX_PAYLOAD : RX_CK1;
        break;
    case RX_PAYLOAD:
        ps->payload[ps->idx++] = c;
        ps->ck = crc_step(ps->ck, c);
        if (ps->idx == ps->len)
            ps->state = RX_CK1;
        break;
    case RX_CK1:
        ps->state = (c == (ps->ck & 0xff)) ? RX_CK2 : RX_IDLE;
        break;
    case RX_CK2:
        ps->state = RX_IDLE;
        return c == (ps->ck >> 8);
    }
    return false;
}

static void store_waypoint(int slot, const uint8_t *p)
{
    vehicle.wp[slot].lat = le32(p);
    vehicle.wp[slot].lon = le32(p + 4);
    vehicle.wp[slot].alt = (int16_t)(p[8] | p[9] << 8);
}

/* payload: slot(2) lat(4) lon(4) alt(2); frame already authenticated by the caller */
void bad_handle_waypoint(const parser_t *ps)
{
    if (ps->len < 12)
        return;
    int16_t slot = (int16_t)(ps->payload[0] | ps->payload[1] << 8);
    if (slot >= MAX_WP)
        return;
    store_waypoint(slot, ps->payload + 2); // expect: signed-length
}

void ok_handle_waypoint(const parser_t *ps)
{
    if (ps->len < 12)
        return;
    int16_t slot = (int16_t)(ps->payload[0] | ps->payload[1] << 8);
    if ((unsigned)slot >= MAX_WP)
        return;
    store_waypoint(slot, ps->payload + 2);
}

static void apply_mode(uint32_t seq, uint8_t mode)
{
    if (seq <= vehicle.last_seq)
        return;
    vehicle.last_seq = seq;
    vehicle.mode = mode;
}

/* payload: seq(4) mode(1) mac(8) */
void bad_handle_mode(const parser_t *ps)
{
    uint8_t mac[8];

    if (ps->len != 13)
        return;
    crypto_blake2b_keyed(mac, sizeof mac, uplink_key, sizeof uplink_key, ps->payload, 5);
    if (memcmp(mac, ps->payload + 5, sizeof mac) != 0) // expect: timing-compare
        return;
    apply_mode((uint32_t)le32(ps->payload), ps->payload[4]);
}

/* payload: seq(4) mode(1) mac(16) */
void ok_handle_mode(const parser_t *ps)
{
    uint8_t mac[16];

    if (ps->len != 21)
        return;
    crypto_blake2b_keyed(mac, sizeof mac, uplink_key, sizeof uplink_key, ps->payload, 5);
    if (crypto_verify16(mac, ps->payload + 5) != 0)
        return;
    apply_mode((uint32_t)le32(ps->payload), ps->payload[4]);
}

/* radio command: 'A', arm flag, seq(4), crc(2) */
void bad_handle_arm(const uint8_t pkt[8])
{
    uint16_t crc = 0xffff;

    for (int i = 0; i < 6; i++)
        crc = crc_step(crc, pkt[i]);
    if (pkt[0] != 'A' || crc != (uint16_t)(pkt[6] | pkt[7] << 8)) // expect: weak-crypto
        return;
    uint32_t seq = (uint32_t)le32(pkt + 2);
    if (seq <= vehicle.last_seq)
        return;
    vehicle.last_seq = seq;
    vehicle.armed = pkt[1] ? 1 : 0;
}
