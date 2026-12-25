/* Airframe controller for the survey quad, RP2040 + ATECC608B, Monocypher 4.
 *
 * Flash map (offsets from XIP_BASE)
 *   0x010000  slot A, runs
 *   0x0A0000  slot B, runs when the boot record says so
 *   0x130000  drop zone, LZ packed image from the ground station
 *   0x1FE000  boot record
 */
#include "fw.h"

#define SLOT_A_OFFS    0x010000u
#define SLOT_B_OFFS    0x0A0000u
#define SLOT_SIZE      0x090000u
#define DROP_OFFS      0x130000u
#define PARAM_VAL_MAX  32
#define FC_PARAM_COUNT 40

typedef enum { AF_OK, AF_E_FORMAT, AF_E_SIG, AF_E_OLD, AF_E_FLASH, AF_E_HW } af_err_t;

typedef struct {
    uint32_t version;
    uint32_t raw_size;
    uint8_t  sig[64];
} drop_hdr_t;

typedef struct PACKED {
    uint8_t type;
    uint8_t id;
    int16_t len;
    uint8_t val[];
} param_set_t;

typedef struct {
    uint8_t val[PARAM_VAL_MAX];
    uint8_t len;
} param_t;

typedef struct lz_stream { const uint8_t *src; uint32_t pos, win[64]; } lz_stream_t;

extern void     lz_open(lz_stream_t *lz, const uint8_t *src);
extern int      lz_page(lz_stream_t *lz, uint8_t page[FLASH_PAGE_SIZE], uint32_t want);
extern uint32_t otp_min_version(void);
extern bool     otp_raise_min_version(uint32_t v);
extern bool     boot_record_select(uint32_t slot_offs);
extern bool     nv_load_u64(uint32_t *hi, uint32_t *lo);
extern bool     nv_store_u64(uint32_t hi, uint32_t lo);
extern const uint8_t release_pk[32];

static param_t s_params[FC_PARAM_COUNT];
static uint8_t s_link_key[32];
static uint32_t s_boot_no;
static uint64_t s_msg_no;
static bool     s_link_ready;

static void slot_erase(uint32_t offs)
{
    uint32_t irq = save_and_disable_interrupts();
    flash_range_erase(offs, SLOT_SIZE);
    restore_interrupts(irq);
}

static void slot_page(uint32_t offs, const uint8_t page[FLASH_PAGE_SIZE])
{
    uint32_t irq = save_and_disable_interrupts();
    flash_range_program(offs, page, FLASH_PAGE_SIZE);
    restore_interrupts(irq);
}

static af_err_t drop_open(drop_hdr_t *h, lz_stream_t *lz)
{
    memcpy(h, (const void *)(XIP_BASE + DROP_OFFS), sizeof *h);
    if (h->raw_size == 0 || h->raw_size > SLOT_SIZE)
        return AF_E_FORMAT;
    if (h->version <= otp_min_version())
        return AF_E_OLD;
    lz_open(lz, (const uint8_t *)(XIP_BASE + DROP_OFFS + sizeof *h));
    return AF_OK;
}

/* Runs from RAM, slot A is not executing at this point. */
af_err_t bad_unpack_drop(void)
{
    crypto_blake2b_ctx b2;
    lz_stream_t lz;
    drop_hdr_t  h;
    uint8_t     page[FLASH_PAGE_SIZE], digest[64];
    uint32_t    at, n;
    af_err_t    err = drop_open(&h, &lz);

    if (err != AF_OK)
        return err;
    crypto_blake2b_init(&b2, sizeof digest);
    crypto_blake2b_update(&b2, (const uint8_t *)&h, offsetof(drop_hdr_t, sig));

    slot_erase(SLOT_A_OFFS);
    for (at = 0; at < h.raw_size; at += n) {
        n = h.raw_size - at;
        if (n > sizeof page)
            n = sizeof page;
        memset(page, 0xFF, sizeof page);
        if (lz_page(&lz, page, n) != (int)n)
            return AF_E_FORMAT;
        crypto_blake2b_update(&b2, page, n);
        slot_page(SLOT_A_OFFS + at, page); // expect: verify-after-use
    }

    crypto_blake2b_final(&b2, digest);
    if (crypto_eddsa_check(h.sig, release_pk, digest, sizeof digest) != 0)
        return AF_E_SIG;
    return otp_raise_min_version(h.version) ? AF_OK : AF_E_FLASH;
}

af_err_t ok_unpack_drop(void)
{
    crypto_blake2b_ctx b2;
    lz_stream_t lz;
    drop_hdr_t  h;
    uint8_t     page[FLASH_PAGE_SIZE], digest[64];
    uint32_t    at, n;
    af_err_t    err = drop_open(&h, &lz);

    if (err != AF_OK)
        return err;
    slot_erase(SLOT_B_OFFS);
    for (at = 0; at < h.raw_size; at += n) {
        n = h.raw_size - at;
        if (n > sizeof page)
            n = sizeof page;
        memset(page, 0xFF, sizeof page);
        if (lz_page(&lz, page, n) != (int)n)
            return AF_E_FORMAT;
        slot_page(SLOT_B_OFFS + at, page);
    }

    crypto_blake2b_init(&b2, sizeof digest);
    crypto_blake2b_update(&b2, (const uint8_t *)&h, offsetof(drop_hdr_t, sig));
    crypto_blake2b_update(&b2, (const uint8_t *)(XIP_BASE + SLOT_B_OFFS), h.raw_size);
    crypto_blake2b_final(&b2, digest);
    if (crypto_eddsa_check(h.sig, release_pk, digest, sizeof digest) != 0)
        return AF_E_SIG;
    if (!otp_raise_min_version(h.version) || !boot_record_select(SLOT_B_OFFS))
        return AF_E_FLASH;
    return AF_OK;
}

/* Binding: the transmitter gets pk over the USB cable, both sides go on with X25519. */
af_err_t bad_bind_begin(uint8_t sk[32], uint8_t pk[32])
{
    srand(time_us_32());
    for (int i = 0; i < 32; i++)
        sk[i] = (uint8_t)(rand() >> 4); // expect: weak-rng
    crypto_x25519_public_key(pk, sk);
    return AF_OK;
}

af_err_t ok_bind_begin(uint8_t sk[32], uint8_t pk[32])
{
    if (atcab_random(sk) != ATCA_SUCCESS) {
        crypto_wipe(sk, 32);
        return AF_E_HW;
    }
    crypto_x25519_public_key(pk, sk);
    return AF_OK;
}

af_err_t bad_param_set(const uint8_t *frame, int frame_len)
{
    const param_set_t *ps = (const param_set_t *)frame;
    param_t *slot;

    if (frame_len < (int)sizeof *ps || ps->id >= FC_PARAM_COUNT)
        return AF_E_FORMAT;
    if (ps->len > PARAM_VAL_MAX || ps->len > frame_len - (int)sizeof *ps)
        return AF_E_FORMAT;
    slot = &s_params[ps->id];
    memcpy(slot->val, ps->val, ps->len); // expect: signed-length
    slot->len = (uint8_t)ps->len;
    return AF_OK;
}

af_err_t ok_param_set(const uint8_t *frame, int frame_len)
{
    const param_set_t *ps = (const param_set_t *)frame;
    param_t *slot;
    unsigned vlen;

    if (frame_len < (int)sizeof *ps || ps->id >= FC_PARAM_COUNT)
        return AF_E_FORMAT;
    vlen = (uint16_t)ps->len;
    if (vlen > PARAM_VAL_MAX || vlen > (unsigned)frame_len - sizeof *ps)
        return AF_E_FORMAT;
    slot = &s_params[ps->id];
    memcpy(slot->val, ps->val, vlen);
    slot->len = (uint8_t)vlen;
    return AF_OK;
}

/* The boot number goes to flash before the link is allowed to send anything. */
bool link_start(const uint8_t key[32])
{
    uint32_t hi, lo;

    s_link_ready = false;
    if (!nv_load_u64(&hi, &lo) || lo == UINT32_MAX)
        return false;
    lo++;
    if (!nv_store_u64(hi, lo))
        return false;
    memcpy(s_link_key, key, sizeof s_link_key);
    s_boot_no = lo;
    s_msg_no = 0;
    s_link_ready = true;
    return true;
}

/* out: nonce(24) mac(16) text(n) */
af_err_t ok_telemetry_seal(const uint8_t *text, size_t n, uint8_t *out, size_t cap)
{
    uint8_t *nonce = out, *mac = out + 24, *ct = out + 40;

    if (!s_link_ready)
        return AF_E_HW;
    if (cap < 40 || n > cap - 40)
        return AF_E_FORMAT;
    memset(nonce, 0, 24);
    memcpy(nonce, &s_boot_no, 4);
    memcpy(nonce + 8, &s_msg_no, 8);
    s_msg_no++;
    crypto_aead_lock(ct, mac, s_link_key, nonce, NULL, 0, text, n);
    return AF_OK;
}
