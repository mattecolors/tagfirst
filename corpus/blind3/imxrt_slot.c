/* Second-stage loader for an HMI panel. i.MX RT1062, eMMC staging, FlexSPI NOR, mbedTLS 3.x. */
#include "fw.h"

typedef int32_t status_t;
enum { kStatus_Success = 0, kStatus_Fail = 1, kStatus_InvalidArgument = 4, kStatus_BadSignature = 9000,
       kStatus_OldVersion = 9001 };
#define ITCM_BASE     0x00000000u
#define ITCM_SIZE     0x00020000u
#define XIP_ALIAS     0x60000000u
#define NOR_APP       0x00100000u
#define NOR_SPARE     0x00400000u
#define SLOT_SIZE     0x00200000u
#define SECTOR        4096u
#define MAX_SEGS      16u

typedef struct { uint32_t magic, version, size, nsegs; } slot_hdr_t;
typedef struct { uint32_t src, dst, len; } seg_t;
typedef void (*entry_t)(void);

status_t emmc_read(uint32_t off, void *dst, uint32_t len);
status_t nor_ip_read(uint32_t off, void *dst, uint32_t len);
status_t nor_write_sector(uint32_t off, const uint8_t *src, uint32_t len);
status_t boot_select(uint32_t nor_off);
uint32_t fuse_min_version(void);
status_t keyblob_store(const uint8_t kek[32]);
status_t load_segment(const seg_t *s);
void crash_report_add(const char *tag, const uint8_t *p, uint32_t n);
extern const uint8_t g_oem_pub_der[];
extern const size_t g_oem_pub_der_len;
extern mbedtls_ctr_drbg_context g_drbg;
extern uint8_t g_sdram[SLOT_SIZE];
static uint8_t s_sector[SECTOR];

static status_t pk_check(mbedtls_md_type_t md, const uint8_t *dg, size_t dglen, const uint8_t sig[256])
{
    mbedtls_pk_context pk;
    int rc;

    mbedtls_pk_init(&pk);
    rc = mbedtls_pk_parse_public_key(&pk, g_oem_pub_der, g_oem_pub_der_len);
    if (rc == 0)
        rc = mbedtls_pk_verify(&pk, md, dg, dglen, sig, 256);
    mbedtls_pk_free(&pk);
    return rc == 0 ? kStatus_Success : kStatus_BadSignature;
}

/* Copies hdr+body from eMMC to NOR; returns the digest and the header of what was copied. */
static status_t copy_and_hash(uint32_t nor, uint32_t total, uint8_t dg[32], slot_hdr_t *h)
{
    mbedtls_sha256_context sha;
    status_t st = kStatus_Fail;
    uint32_t off, n;

    mbedtls_sha256_init(&sha);
    if (mbedtls_sha256_starts(&sha, 0) != 0)
        goto out;
    for (off = 0; off < total; off += n) {
        n = MIN(SECTOR, total - off);
        if (emmc_read(off, s_sector, n) != kStatus_Success || mbedtls_sha256_update(&sha, s_sector, n) != 0)
            goto out;
        if (off == 0)
            memcpy(h, s_sector, sizeof *h);
        if (nor_write_sector(nor + off, s_sector, n) != kStatus_Success)
            goto out;
    }
    if (mbedtls_sha256_finish(&sha, dg) == 0)
        st = kStatus_Success;
out:
    mbedtls_sha256_free(&sha);
    return st;
}

status_t bad_slot_install(void)
{
    slot_hdr_t h;
    uint8_t dg[32], sig[256];
    uint32_t total;
    status_t st;

    if (emmc_read(0, &h, sizeof h) != kStatus_Success || h.size > SLOT_SIZE - sizeof h)
        return kStatus_InvalidArgument;
    total = sizeof h + h.size;
    if (emmc_read(total, sig, sizeof sig) != kStatus_Success)
        return kStatus_Fail;
    if (copy_and_hash(NOR_APP, total, dg, &h) != kStatus_Success) // expect: verify-after-use
        return kStatus_Fail;
    st = pk_check(MBEDTLS_MD_SHA256, dg, sizeof dg, sig);
    if (st != kStatus_Success)
        return st;
    return h.version < fuse_min_version() ? kStatus_OldVersion : boot_select(NOR_APP);
}

status_t ok_slot_install(void)
{
    slot_hdr_t h;
    uint8_t dg[32], sig[256];
    uint32_t total;
    status_t st;

    if (emmc_read(0, &h, sizeof h) != kStatus_Success || h.size > SLOT_SIZE - sizeof h)
        return kStatus_InvalidArgument;
    total = sizeof h + h.size;
    if (emmc_read(total, sig, sizeof sig) != kStatus_Success)
        return kStatus_Fail;
    if (copy_and_hash(NOR_SPARE, total, dg, &h) != kStatus_Success)
        return kStatus_Fail;
    st = pk_check(MBEDTLS_MD_SHA256, dg, sizeof dg, sig);
    if (st != kStatus_Success)
        return st;
    if (h.version < fuse_min_version())
        return kStatus_OldVersion;
    return boot_select(NOR_SPARE);
}

status_t bad_slot_segments(const slot_hdr_t *h)
{
    static seg_t table[MAX_SEGS];
    uint32_t bytes = h->nsegs * (uint32_t)sizeof(seg_t);

    if (bytes > sizeof table) // expect: length-overflow
        return kStatus_InvalidArgument;
    if (emmc_read(sizeof *h, table, bytes) != kStatus_Success)
        return kStatus_Fail;
    for (uint32_t i = 0; i < h->nsegs; i++)
        if (load_segment(&table[i]) != kStatus_Success)
            return kStatus_Fail;
    return kStatus_Success;
}

/* Runs the touch-controller patch from ITCM. Layout in NOR: 256-byte signature, then code. */
status_t bad_slot_run_patch(uint32_t nor, uint32_t len)
{
    const uint8_t *x = (const uint8_t *)(uintptr_t)(XIP_ALIAS + nor);
    uint8_t dg[32];

    if (len == 0 || len > ITCM_SIZE || nor > SLOT_SIZE)
        return kStatus_InvalidArgument;
    if (mbedtls_sha256(x + 256, len, dg, 0) != 0)
        return kStatus_Fail;
    if (pk_check(MBEDTLS_MD_SHA256, dg, sizeof dg, x) != kStatus_Success)
        return kStatus_BadSignature;
    if (nor_ip_read(nor + 256, (void *)(uintptr_t)ITCM_BASE, len) != kStatus_Success) // expect: verify-toctou
        return kStatus_Fail;
    ((entry_t)(uintptr_t)(ITCM_BASE | 1u))();
    return kStatus_Success;
}

status_t ok_slot_run_patch(uint32_t nor, uint32_t len)
{
    const uint8_t *itcm = (const uint8_t *)(uintptr_t)ITCM_BASE;
    uint8_t dg[32], sig[256];

    if (len == 0 || len > ITCM_SIZE || nor > SLOT_SIZE)
        return kStatus_InvalidArgument;
    if (nor_ip_read(nor, sig, sizeof sig) != kStatus_Success ||
        nor_ip_read(nor + 256, (void *)(uintptr_t)ITCM_BASE, len) != kStatus_Success)
        return kStatus_Fail;
    if (mbedtls_sha256(itcm, len, dg, 0) != 0 || pk_check(MBEDTLS_MD_SHA256, dg, sizeof dg, sig) != kStatus_Success)
        return kStatus_BadSignature;
    ((entry_t)(uintptr_t)(ITCM_BASE | 1u))();
    return kStatus_Success;
}

status_t bad_slot_recovery(uint32_t len, const uint8_t sig[256])
{
    const slot_hdr_t *h = (const slot_hdr_t *)g_sdram;
    uint8_t dg[20];

    if (len < sizeof *h || len > sizeof g_sdram)
        return kStatus_InvalidArgument;
    if (mbedtls_sha1(g_sdram, len, dg) != 0) // expect: weak-crypto
        return kStatus_Fail;
    if (pk_check(MBEDTLS_MD_SHA1, dg, sizeof dg, sig) != kStatus_Success)
        return kStatus_BadSignature;
    if (h->version < fuse_min_version())
        return kStatus_OldVersion;
    for (uint32_t off = 0; off < len; off += SECTOR)
        if (nor_write_sector(NOR_APP + off, g_sdram + off, MIN(SECTOR, len - off)) != kStatus_Success)
            return kStatus_Fail;
    return kStatus_Success;
}

/* Build fingerprint for grouping crash reports on the support server. */
void ok_slot_crash_tag(uint32_t len)
{
    uint8_t dg[20];

    if (len > SLOT_SIZE)
        return;
    if (mbedtls_sha1((const uint8_t *)(uintptr_t)(XIP_ALIAS + NOR_APP), len, dg) == 0)
        crash_report_add("build", dg, 8);
}

status_t bad_slot_new_kek(void)
{
    uint8_t kek[32];
    status_t st;

    mbedtls_ctr_drbg_random(&g_drbg, kek, sizeof kek); // expect: rng-ignored
    st = keyblob_store(kek);
    mbedtls_platform_zeroize(kek, sizeof kek);
    return st;
}
