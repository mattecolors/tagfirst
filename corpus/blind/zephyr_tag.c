/* BLE asset tag: GATT write handlers and status report. */
#include "fw.h"

#define HIST_SIZE   128
#define FRAME_MAX   64
#define PIN_LEN     6
#define ID_TXCTR    7

extern struct nvs_fs tag_fs;
extern psa_key_id_t status_key_a;
extern psa_key_id_t status_key_b;

static uint8_t hist[HIST_SIZE];
static size_t hist_wr;
static uint8_t stored_pin[PIN_LEN];          /* loaded from settings at boot */
static bool unlocked;
static char peer_label[32];

struct status {
    uint16_t battery_mv;
    int16_t temp_c;
    uint32_t steps;
};

static void hist_reserve(size_t n)
{
    if (hist_wr + n > sizeof hist)
        hist_wr = 0;
}

/* monotonic value kept in NVS; nonzero return means do not use it */
static int next_tx_counter(uint32_t *out)
{
    uint32_t v = 0;
    ssize_t r = nvs_read(&tag_fs, ID_TXCTR, &v, sizeof v);

    if (r != (ssize_t)sizeof v && r != -2 /* ENOENT */)
        return -1;
    if (v == UINT32_MAX)
        return -1;
    v++;
    if (nvs_write(&tag_fs, ID_TXCTR, &v, sizeof v) != (ssize_t)sizeof v)
        return -1;
    *out = v;
    return 0;
}

ssize_t bad_write_history(struct bt_conn *conn, const struct bt_gatt_attr *attr,
                          const void *buf, uint16_t len, uint16_t offset, uint8_t flags)
{
    const uint8_t *p = buf;

    if (offset != 0)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
    if (len > FRAME_MAX)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);

    size_t n = (size_t)len - 3; // expect: length-overflow
    hist_reserve(n);
    memcpy(&hist[hist_wr], p + 3, n);
    hist_wr += n;
    return len;
}

ssize_t ok_write_history(struct bt_conn *conn, const struct bt_gatt_attr *attr,
                         const void *buf, uint16_t len, uint16_t offset, uint8_t flags)
{
    const uint8_t *p = buf;

    if (offset != 0)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
    if (len < 3 || len > FRAME_MAX)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);

    size_t n = (size_t)len - 3;
    hist_reserve(n);
    memcpy(&hist[hist_wr], p + 3, n);
    hist_wr += n;
    return len;
}

int bad_send_status(struct bt_conn *conn, const struct bt_gatt_attr *attr, const struct status *st)
{
    static const uint8_t nonce[12];
    uint8_t out[sizeof *st + 16];
    size_t out_len = 0;

    psa_status_t rc = psa_aead_encrypt(status_key_a, PSA_ALG_GCM, nonce, sizeof nonce, NULL, 0, // expect: nonce-reuse
                                       (const uint8_t *)st, sizeof *st, out, sizeof out, &out_len);
    if (rc != PSA_SUCCESS)
        return -1;
    return bt_gatt_notify(conn, attr, out, (uint16_t)out_len);
}

int ok_send_status(struct bt_conn *conn, const struct bt_gatt_attr *attr, const struct status *st)
{
    uint8_t pkt[4 + sizeof *st + 16];
    uint8_t nonce[12] = {0};
    uint32_t ctr;
    size_t out_len = 0;

    if (next_tx_counter(&ctr) != 0)
        return -1;
    memcpy(nonce, &ctr, sizeof ctr);
    memcpy(pkt, &ctr, sizeof ctr);

    if (psa_aead_encrypt(status_key_b, PSA_ALG_GCM, nonce, sizeof nonce, NULL, 0,
                         (const uint8_t *)st, sizeof *st, pkt + 4, sizeof pkt - 4,
                         &out_len) != PSA_SUCCESS)
        return -1;
    return bt_gatt_notify(conn, attr, pkt, (uint16_t)(4 + out_len));
}

static bool pin_matches(const uint8_t *cand)
{
    for (int i = 0; i < PIN_LEN; i++) {
        if (cand[i] != stored_pin[i]) // expect: timing-compare
            return false;
    }
    return true;
}

ssize_t bad_write_unlock(struct bt_conn *conn, const struct bt_gatt_attr *attr,
                         const void *buf, uint16_t len, uint16_t offset, uint8_t flags)
{
    if (offset != 0 || len != PIN_LEN)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
    if (!pin_matches(buf))
        return BT_GATT_ERR(BT_ATT_ERR_AUTHENTICATION);
    unlocked = true;
    return len;
}

static bool same_bytes(const uint8_t *a, const uint8_t *b, size_t n)
{
    volatile uint8_t d = 0;
    while (n--)
        d |= (uint8_t)(*a++ ^ *b++);
    return d == 0;
}

ssize_t ok_write_unlock(struct bt_conn *conn, const struct bt_gatt_attr *attr,
                        const void *buf, uint16_t len, uint16_t offset, uint8_t flags)
{
    if (offset != 0 || len != PIN_LEN)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
    if (!same_bytes(buf, stored_pin, PIN_LEN))
        return BT_GATT_ERR(BT_ATT_ERR_AUTHENTICATION);
    unlocked = true;
    return len;
}

ssize_t bad_write_label(struct bt_conn *conn, const struct bt_gatt_attr *attr,
                        const void *buf, uint16_t len, uint16_t offset, uint8_t flags)
{
    if (offset != 0 || len >= sizeof peer_label)
        return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
    memcpy(peer_label, buf, len);
    peer_label[len] = '\0';
    LOG_INF("label set: ");
    printk(peer_label); // expect: format-string
    printk("\n");
    return len;
}
