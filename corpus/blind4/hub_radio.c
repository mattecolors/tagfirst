// hub_radio.c: everything on the smart home hub that touches the 802.15.4 side.
//   - firmware for the radio coprocessor (NCP) and for the display module
//   - network key handling
//   - device names on the little LCD
#include "fw.h"

#define HUB_ERR(...)  do { hub_log("radio: " __VA_ARGS__); } while (0)
#define HUB_DBG(...)  do { if (g_debug) hub_log("radio: " __VA_ARGS__); } while (0)
#define HUB_HEX(t, p, n) do { if (g_debug) hub_hexdump((t), (p), (n)); } while (0)

#define NCP_MAGIC     0x4e435046
#define NCP_IMG_MAX   (512 * 1024)
#define NAME_MAX      32

extern bool g_debug;            // "debug=1" in hub.conf, on for beta units
extern mbedtls_pk_context g_hub_vendor_pk;

struct ncp_hdr {
    uint32_t magic;
    uint32_t version;
    uint32_t length;
    uint8_t  sha256[32];        // payload
    uint8_t  sig_len;
    uint8_t  sig[72];           // over the fields above, empty in old files
} PACKED;

struct hub {
    mbedtls_ctr_drbg_context drbg;
    uint8_t  nwk_key[16];
    uint8_t  nwk_seq;
    uint16_t pan_id;
};

struct device {
    uint16_t addr;
    uint8_t  link_key[16];
    char     name[NAME_MAX + 1];  // basic cluster, sent by the device; always terminated
};

// Size, version and payload hash. Leaves *payload pointing into img.
static int ncp_parse(const uint8_t *img, size_t len, struct ncp_hdr *h, const uint8_t **payload)
{
    uint8_t sha[32];

    if (len < sizeof(*h) || len > NCP_IMG_MAX)
        return -EINVAL;
    memcpy(h, img, sizeof(*h));
    if (h->magic != NCP_MAGIC || h->length == 0 || h->length != len - sizeof(*h))
        return -EINVAL;
    if (h->version <= ncp_version())
        return -EALREADY;
    *payload = img + sizeof(*h);
    if (mbedtls_sha256(*payload, h->length, sha, 0) != 0 || memcmp(sha, h->sha256, sizeof(sha)) != 0)
        return -EBADMSG;
    return 0;
}

static int ncp_flash(const uint8_t *p, uint32_t len)
{
    uint32_t off, n;

    if (ncp_erase(len))
        return -EIO;
    for (off = 0; off < len; off += n) {
        n = MIN(len - off, 256u);
        if (ncp_write(off, p + off, n))
            return -EIO;
    }
    return ncp_reboot();
}

// img was fetched from the update mirror into RAM
int bad_hub_update_ncp(const uint8_t *img, size_t len)
{
    struct ncp_hdr h;
    const uint8_t *payload;
    int rc = ncp_parse(img, len, &h, &payload);

    if (rc) {
        HUB_ERR("ncp image: %d\n", rc);
        return rc;
    }
    HUB_DBG("ncp %08x -> %08x\n", (unsigned)ncp_version(), (unsigned)h.version);
    return ncp_flash(payload, h.length); // expect: unverified-image
}

int ok_hub_update_ncp_beta(const uint8_t *img, size_t len)
{
    struct ncp_hdr h;
    const uint8_t *payload;
    uint8_t dig[32];
    int rc = ncp_parse(img, len, &h, &payload);

    if (rc) {
        HUB_ERR("ncp image: %d\n", rc);
        return rc;
    }
    if (h.sig_len == 0 || h.sig_len > sizeof(h.sig))
        return -EBADMSG;
    // the header carries the payload hash, so signing the header is enough
    rc = mbedtls_sha256((const uint8_t *)&h, offsetof(struct ncp_hdr, sig_len), dig, 0);
    if (rc == 0)
        rc = mbedtls_pk_verify(&g_hub_vendor_pk, MBEDTLS_MD_SHA256, dig, sizeof(dig), h.sig, h.sig_len);
    if (rc) {
        HUB_ERR("ncp image: signature -0x%04x\n", (unsigned)-rc);
        return -EBADMSG;
    }
    return ncp_flash(payload, h.length);
}

int bad_hub_form_network(struct hub *hub, uint16_t pan_id)
{
    hub->pan_id = pan_id;
    hub->nwk_seq = 0;
    mbedtls_ctr_drbg_random(&hub->drbg, hub->nwk_key, sizeof(hub->nwk_key)); // expect: rng-ignored
    if (kvs_put_protected("nwk.key", hub->nwk_key, sizeof(hub->nwk_key))) {
        HUB_ERR("cannot store network key\n");
        return -EIO;
    }
    HUB_DBG("network %04x formed\n", pan_id);
    return 0;
}

int ok_hub_rotate_network_key(struct hub *hub)
{
    uint8_t fresh[16];
    int rc;

    rc = mbedtls_ctr_drbg_random(&hub->drbg, fresh, sizeof(fresh));
    if (rc) {
        HUB_ERR("drbg -0x%04x, keeping key %u\n", (unsigned)-rc, hub->nwk_seq);
        goto out;
    }
    rc = kvs_put_protected("nwk.key", fresh, sizeof(fresh));
    if (rc) {
        HUB_ERR("cannot store network key\n");
        goto out;
    }
    memcpy(hub->nwk_key, fresh, sizeof(fresh));
    hub->nwk_seq++;
out:
    mbedtls_platform_zeroize(fresh, sizeof(fresh));
    return rc ? -EIO : 0;
}

int bad_hub_admit(struct hub *hub, const struct device *dev)
{
    int rc = zb_transport_key(dev->addr, dev->link_key, hub->nwk_key, hub->nwk_seq);

    HUB_DBG("transport key %u to %04x: %d\n", hub->nwk_seq, dev->addr, rc);
    HUB_HEX("nwk", hub->nwk_key, sizeof(hub->nwk_key)); // expect: secret-logged
    return rc;
}

int ok_hub_readmit(struct hub *hub, const struct device *dev)
{
    int rc = zb_transport_key(dev->addr, dev->link_key, hub->nwk_key, hub->nwk_seq);

    HUB_DBG("network key seq %u resent to %04x (link key %u bytes): %d\n",
            hub->nwk_seq, dev->addr, (unsigned)sizeof(dev->link_key), rc);
    HUB_HEX("dev addr", &dev->addr, sizeof(dev->addr));
    return rc;
}

void bad_hub_show_joined(const struct device *dev)
{
    lcd_printf(0, "New device");
    lcd_printf(1, dev->name); // expect: format-string
}

void ok_hub_show_left(const struct device *dev, bool compact)
{
    const char *fmt = compact ? "%.8s" : "%.16s";

    lcd_printf(0, "Device left");
    lcd_printf(1, fmt, dev->name);
}
