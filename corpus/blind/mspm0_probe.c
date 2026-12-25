/* Soil probe (MSPM0): command port and encrypted readings. */
#include "fw.h"

#define CAL_WORDS    4
#define SEQ_SLOT_A   0x0001F000u
#define SEQ_SLOT_B   0x0001F400u

static uint8_t master_key[32];                 /* loaded from the protected region */
static struct tc_aes_key_sched_struct cal_sched;
static struct tc_aes_key_sched_struct session_sched;
static struct tc_aes_key_sched_struct report_sched;
static struct tc_aes_key_sched_struct alarm_sched;
static uint16_t cal_table[CAL_WORDS];

#define RX()    DL_UART_Main_receiveDataBlocking(UART_0_INST)
#define TX(b)   DL_UART_Main_transmitDataBlocking(UART_0_INST, (b))

static void rx_block(uint8_t *p, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        p[i] = RX();
}

static void tx_block(const uint8_t *p, unsigned n)
{
    for (unsigned i = 0; i < n; i++)
        TX(p[i]);
}

static void zero(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
}

static int slot_store(uint32_t addr, uint32_t v)
{
    uint32_t w[2] = { v, ~v };
    DL_FlashCTL_unprotectSector(FLASHCTL, addr, DL_FLASHCTL_REGION_SELECT_MAIN);
    if (DL_FlashCTL_eraseMemoryFromRAM(FLASHCTL, addr, DL_FLASHCTL_COMMAND_SIZE_SECTOR)
        != DL_FLASHCTL_COMMAND_STATUS_PASSED)
        return -1;
    DL_FlashCTL_unprotectSector(FLASHCTL, addr, DL_FLASHCTL_REGION_SELECT_MAIN);
    if (DL_FlashCTL_programMemoryFromRAM64WithECCGenerated(FLASHCTL, addr, w)
        != DL_FLASHCTL_COMMAND_STATUS_PASSED)
        return -1;
    return 0;
}

static int seq_next(uint32_t *out)
{
    const volatile uint32_t *a = (const volatile uint32_t *)SEQ_SLOT_A;
    const volatile uint32_t *b = (const volatile uint32_t *)SEQ_SLOT_B;
    uint32_t va = (a[0] == ~a[1]) ? a[0] : 0;
    uint32_t vb = (b[0] == ~b[1]) ? b[0] : 0;
    uint32_t hi = va > vb ? va : vb;

    if (hi == UINT32_MAX || slot_store(va > vb ? SEQ_SLOT_B : SEQ_SLOT_A, hi + 1) != 0)
        return -1;
    *out = hi + 1;
    return 0;
}

void bad_cmd_set_tag(void)
{
    static uint8_t tag[16];
    int8_t len = (int8_t)RX();

    if (len > (int8_t)sizeof tag) {
        TX('E');
        return;
    }
    for (uint8_t i = 0; i < (uint8_t)len; i++)
        tag[i] = RX(); // expect: signed-length
    TX('K');
}

void ok_cmd_set_tag(void)
{
    static uint8_t tag[16];
    uint8_t len = RX();

    if (len > sizeof tag) {
        TX('E');
        return;
    }
    for (uint8_t i = 0; i < len; i++)
        tag[i] = RX();
    TX('K');
}

void bad_cmd_load_cal(void)
{
    uint8_t ctr[16], enc[CAL_WORDS * 2], plain[CAL_WORDS * 2];

    rx_block(ctr, sizeof ctr);
    rx_block(enc, sizeof enc);
    if (tc_ctr_mode(plain, sizeof plain, enc, sizeof enc, ctr, &cal_sched) != TC_CRYPTO_SUCCESS) // expect: unauth-crypto
        return;
    for (int i = 0; i < CAL_WORDS; i++)
        cal_table[i] = (uint16_t)(plain[2 * i] | (plain[2 * i + 1] << 8));
    TX('K');
}

static int derive_session(const uint8_t *sid, unsigned n, uint8_t out[32])
{
    struct tc_hmac_state_struct h;
    int ok = tc_hmac_set_key(&h, master_key, sizeof master_key) == TC_CRYPTO_SUCCESS &&
             tc_hmac_init(&h) == TC_CRYPTO_SUCCESS &&
             tc_hmac_update(&h, sid, n) == TC_CRYPTO_SUCCESS &&
             tc_hmac_final(out, 32, &h) == TC_CRYPTO_SUCCESS;
    zero(&h, sizeof h);
    return ok ? 0 : -1;
}

int bad_open_session(void)
{
    uint8_t sid[8];
    uint8_t sk[32];

    rx_block(sid, sizeof sid);
    if (derive_session(sid, sizeof sid, sk) != 0) {
        zero(sk, sizeof sk);
        return -1;
    }
    tc_aes128_set_encrypt_key(&session_sched, sk);
    TX('S');
    return 0; // expect: secret-not-wiped
}

int ok_open_session(void)
{
    uint8_t sid[8];
    uint8_t sk[32];
    int rc = -1;

    rx_block(sid, sizeof sid);
    if (derive_session(sid, sizeof sid, sk) == 0 &&
        tc_aes128_set_encrypt_key(&session_sched, sk) == TC_CRYPTO_SUCCESS) {
        TX('S');
        rc = 0;
    }
    zero(sk, sizeof sk);
    return rc;
}

int bad_send_reading(uint16_t moisture, int16_t temp)
{
    struct tc_ccm_mode_struct ccm;
    uint8_t nonce[13] = {0};
    uint8_t pt[4] = { (uint8_t)moisture, (uint8_t)(moisture >> 8), (uint8_t)temp, (uint8_t)(temp >> 8) };
    uint8_t out[sizeof pt + 4];
    uint32_t seq;

    if (seq_next(&seq) != 0)
        return -1;
    memcpy(nonce, &seq, sizeof seq);
    if (tc_ccm_config(&ccm, &report_sched, nonce, sizeof nonce, 4) != TC_CRYPTO_SUCCESS)
        return -1;
    if (tc_ccm_generation_encryption(out, sizeof out, NULL, 0, pt, sizeof pt, &ccm) != TC_CRYPTO_SUCCESS) // expect: weak-crypto
        return -1;
    tx_block(nonce, sizeof seq);
    tx_block(out, sizeof out);
    return 0;
}

int ok_send_alarm(uint16_t code, uint16_t value)
{
    struct tc_ccm_mode_struct ccm;
    uint8_t nonce[13] = {0};
    uint8_t pt[4] = { (uint8_t)code, (uint8_t)(code >> 8), (uint8_t)value, (uint8_t)(value >> 8) };
    uint8_t out[sizeof pt + 8];
    uint32_t seq;

    if (seq_next(&seq) != 0)
        return -1;
    memcpy(nonce, &seq, sizeof seq);
    if (tc_ccm_config(&ccm, &alarm_sched, nonce, sizeof nonce, 8) != TC_CRYPTO_SUCCESS)
        return -1;
    if (tc_ccm_generation_encryption(out, sizeof out, NULL, 0, pt, sizeof pt, &ccm) != TC_CRYPTO_SUCCESS)
        return -1;
    tx_block(nonce, sizeof seq);
    tx_block(out, sizeof out);
    return 0;
}
