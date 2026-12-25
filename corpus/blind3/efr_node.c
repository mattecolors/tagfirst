/* Light switch on a proprietary 802.15.4 mesh. Silicon Labs EFR32MG21, SE Manager, NVM3. */
#include "fw.h"

typedef uint32_t sl_status_t;
#define SL_STATUS_OK 0u
#define SL_STATUS_FAIL 1u
#define SL_STATUS_NOT_FOUND 0x1Eu
typedef struct { uint32_t st[24]; } sl_se_command_context_t;
typedef struct { uint32_t type, size, flags; struct { uint32_t method; uint8_t *buf; } storage; } sl_se_key_descriptor_t;
typedef struct nvm3_Handle nvm3_Handle_t;
sl_status_t sl_se_init_command_context(sl_se_command_context_t *cmd_ctx);
sl_status_t sl_se_ccm_encrypt_and_tag(sl_se_command_context_t *cmd_ctx, const sl_se_key_descriptor_t *key,
                                      size_t length, const unsigned char *iv, size_t iv_len, const unsigned char *add,
                                      size_t add_len, const unsigned char *input, unsigned char *output,
                                      unsigned char *tag, size_t tag_len);
sl_status_t nvm3_incrementCounter(nvm3_Handle_t *h, uint32_t key, uint32_t *newValue);
extern nvm3_Handle_t *nvm3_defaultHandle;
sl_status_t rail_tx(const void *p, size_t n);
extern const uint8_t g_eui64[8];
extern sl_se_key_descriptor_t g_net_key;

#define NVM3_KEY_TXCTR 0x0101u
#define BODY_MAX 48u
typedef struct PACKED { uint8_t src[8]; uint32_t ctr; uint8_t cluster; uint8_t len; uint8_t body[BODY_MAX + 16]; } mesh_pkt_t;
typedef struct { uint8_t key[16]; uint8_t pub[64]; uint32_t frames; uint8_t index; } link_info_t;
typedef sl_status_t (*cluster_fn)(const uint8_t *body, uint8_t len);
sl_status_t on_off_cb(const uint8_t *body, uint8_t len);
sl_status_t level_cb(const uint8_t *body, uint8_t len);
static const cluster_fn k_clusters[8] = { [1] = on_off_cb, [2] = level_cb };

static sl_status_t mesh_send(uint32_t ctr, uint8_t cluster, const uint8_t *body, uint8_t len)
{
    sl_se_command_context_t cc;
    mesh_pkt_t p = { .ctr = ctr, .cluster = cluster, .len = len };
    uint8_t iv[13] = { 0 };

    if (len > BODY_MAX || sl_se_init_command_context(&cc) != SL_STATUS_OK)
        return SL_STATUS_FAIL;
    memcpy(p.src, g_eui64, 8);
    memcpy(iv, g_eui64, 8);
    memcpy(iv + 8, &ctr, 4);
    if (sl_se_ccm_encrypt_and_tag(&cc, &g_net_key, len, iv, sizeof iv, (const uint8_t *)&p,
                                  offsetof(mesh_pkt_t, body), body, p.body, p.body + len, 16) != SL_STATUS_OK)
        return SL_STATUS_FAIL;
    return rail_tx(&p, offsetof(mesh_pkt_t, body) + len + 16u);
}

sl_status_t bad_efr_announce(uint16_t batt_mv, uint8_t sw_ver)
{
    uint8_t b[3] = { (uint8_t)batt_mv, (uint8_t)(batt_mv >> 8), sw_ver };

    return mesh_send(0, 7, b, sizeof b); // expect: nonce-reuse
}

sl_status_t ok_efr_announce(uint16_t batt_mv, uint8_t sw_ver)
{
    uint8_t b[3] = { (uint8_t)batt_mv, (uint8_t)(batt_mv >> 8), sw_ver };
    uint32_t ctr;

    if (nvm3_incrementCounter(nvm3_defaultHandle, NVM3_KEY_TXCTR, &ctr) != SL_STATUS_OK || ctr == UINT32_MAX)
        return SL_STATUS_FAIL;
    return mesh_send(ctr, 7, b, sizeof b);
}

void bad_efr_cli_links(const link_info_t *l, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        printf("%2u frames=%lu ", l[i].index, (unsigned long)l[i].frames);
        for (size_t j = 0; j < sizeof l[i].key; j++)
            printf("%02X", l[i].key[j]); // expect: secret-logged
        printf("\n");
    }
}

void ok_efr_cli_links(const link_info_t *l, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        printf("%2u frames=%lu ", l[i].index, (unsigned long)l[i].frames);
        for (size_t j = 0; j < sizeof l[i].pub; j++)
            printf("%02X", l[i].pub[j]);
        printf("\n");
    }
}

sl_status_t ok_efr_cluster_rx(uint8_t cluster, const uint8_t *body, uint8_t len)
{
    if (cluster >= sizeof k_clusters / sizeof k_clusters[0] || k_clusters[cluster] == NULL || len > BODY_MAX)
        return SL_STATUS_NOT_FOUND;
    return k_clusters[cluster](body, len);
}
