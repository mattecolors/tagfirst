/* Field node: host link over USART1 using the HAL drivers. */
#include "fw.h"

#define CFG_SIZE   64
#define TOKEN_LEN  16
#define TOKEN_FLASH_ADDR 0x0803F800u
#define KEY_FLASH_ADDR   0x0803F900u

extern UART_HandleTypeDef huart1;
extern RNG_HandleTypeDef hrng;

static uint8_t g_cfg[CFG_SIZE];
static uint8_t g_maint_mode;

static HAL_StatusTypeDef link_rx(uint8_t *dst, uint16_t n)
{
    return HAL_UART_Receive(&huart1, dst, n, 200);
}

static void link_tx(const uint8_t *src, uint16_t n)
{
    (void)HAL_UART_Transmit(&huart1, src, n, 200);
}

static int equal_ct(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++)
        acc |= (uint8_t)(a[i] ^ b[i]);
    return acc == 0;
}

static int response_matches(const uint8_t *chal, size_t n, const uint8_t *resp)
{
    Hmac h;
    uint8_t mac[WC_SHA256_DIGEST_SIZE];
    int ok = 0;

    if (wc_HmacInit(&h, NULL, INVALID_DEVID) != 0)
        return 0;
    if (wc_HmacSetKey(&h, WC_SHA256, (const byte *)KEY_FLASH_ADDR, 32) == 0 &&
        wc_HmacUpdate(&h, chal, (word32)n) == 0 &&
        wc_HmacFinal(&h, mac) == 0)
        ok = equal_ct(mac, resp, sizeof mac);
    wc_HmacFree(&h);
    return ok;
}

void bad_cfg_patch(void)
{
    uint8_t hdr[2];
    uint8_t payload[CFG_SIZE];

    if (link_rx(hdr, 2) != HAL_OK)
        return;
    uint16_t off = hdr[0];
    uint16_t len = hdr[1];
    if (off >= CFG_SIZE || len > CFG_SIZE)
        return;
    if (link_rx(payload, len) != HAL_OK)
        return;
    memcpy(&g_cfg[off], payload, len); // expect: tainted-length
}

void ok_cfg_patch(void)
{
    uint8_t hdr[2];
    uint8_t payload[CFG_SIZE];

    if (link_rx(hdr, 2) != HAL_OK)
        return;
    uint16_t off = hdr[0];
    uint16_t len = hdr[1];
    if (off + len > CFG_SIZE)
        return;
    if (link_rx(payload, len) != HAL_OK)
        return;
    memcpy(&g_cfg[off], payload, len);
}

void bad_banner_update(void)
{
    static uint8_t banner[80];
    uint8_t hdr[2];

    if (link_rx(hdr, 2) != HAL_OK)
        return;
    int16_t n = (int16_t)(hdr[0] | (hdr[1] << 8));
    if (n > (int)sizeof banner)
        return;
    if (link_rx(banner, (uint16_t)n) != HAL_OK) // expect: signed-length
        return;
    link_tx((const uint8_t *)"OK", 2);
}

void ok_banner_update(void)
{
    static uint8_t banner[80];
    uint8_t hdr[2];

    if (link_rx(hdr, 2) != HAL_OK)
        return;
    int16_t n = (int16_t)(hdr[0] | (hdr[1] << 8));
    if (n <= 0 || n > (int)sizeof banner)
        return;
    if (link_rx(banner, (uint16_t)n) != HAL_OK)
        return;
    link_tx((const uint8_t *)"OK", 2);
}

void bad_maint_enter(void)
{
    uint8_t got[TOKEN_LEN];
    const uint8_t *want = (const uint8_t *)TOKEN_FLASH_ADDR;

    if (link_rx(got, sizeof got) != HAL_OK)
        return;
    if (memcmp(got, want, TOKEN_LEN) != 0) { // expect: timing-compare
        link_tx((const uint8_t *)"NO", 2);
        return;
    }
    g_maint_mode = 1;
}

void ok_maint_enter(void)
{
    uint8_t got[TOKEN_LEN];
    const uint8_t *want = (const uint8_t *)TOKEN_FLASH_ADDR;

    if (link_rx(got, sizeof got) != HAL_OK)
        return;
    if (!equal_ct(got, want, TOKEN_LEN)) {
        link_tx((const uint8_t *)"NO", 2);
        return;
    }
    g_maint_mode = 1;
}

void bad_login_challenge(void)
{
    uint32_t chal[4];
    uint8_t resp[WC_SHA256_DIGEST_SIZE];

    for (int i = 0; i < 4; i++)
        chal[i] = HAL_GetTick() * 2654435761u + (uint32_t)i; // expect: weak-rng
    link_tx((const uint8_t *)chal, sizeof chal);

    if (link_rx(resp, sizeof resp) != HAL_OK)
        return;
    if (response_matches((const uint8_t *)chal, sizeof chal, resp))
        g_maint_mode = 1;
}
