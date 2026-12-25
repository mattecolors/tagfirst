/**
 * @file    s32k_uds_prog.c
 * @brief   UDS programming session, seat module, S32K144 with CSEc
 *
 * ISO 14229 services 0x27, 0x31, 0x34, 0x36, 0x37.  Service handlers get the
 * request without the SID and return a negative response code, 0 means positive.
 */
#include "fw.h"

typedef uint8_t Nrc_t;

#define NRC_OK                      0x00u
#define NRC_INCORRECT_LENGTH        0x13u
#define NRC_CONDITIONS_NOT_CORRECT  0x22u
#define NRC_SEQUENCE_ERROR          0x24u
#define NRC_REQUEST_OUT_OF_RANGE    0x31u
#define NRC_SECURITY_ACCESS_DENIED  0x33u
#define NRC_GENERAL_PROG_FAILURE    0x72u

#define APPL_START      0x00010000u
#define APPL_END        0x00080000u
#define FBL_DRV_SIZE    2048u
#define FBL_MAC_SIZE    16u
#define CSEC_TIMEOUT    50u

typedef enum { DL_IDLE, DL_ACTIVE, DL_DONE } DlState_t;

typedef struct {
    DlState_t state;
    uint32_t  start;
    uint32_t  size;
    uint32_t  written;
    uint8_t   blockSeq;
} Download_t;

typedef struct {
    uint32_t swVersion;
    uint32_t length;
    uint8_t  cmac[16];
} ApplTrailer_t;

typedef status_t (*FblDrvEntry_t)(uint32_t cmd, uint32_t addr, uint32_t len);

extern flash_ssd_config_t g_flashSSDConfig;
extern bool     Fbl_Unlocked(void);
extern bool     Fbl_EraseAppl(void);
extern uint32_t Fbl_InstalledVersion(void);
extern bool     Fbl_StoreInstalledVersion(uint32_t v);
extern uint32_t Crc32_Calculate(const uint8_t *data, uint32_t len);
extern void     Uds_PositiveResponse(const uint8_t *data, uint8_t len);

static Download_t s_dl;
static uint8_t    s_drvRam[FBL_DRV_SIZE] __attribute__((aligned(4), section(".code_ram")));
static uint32_t   s_drvLen;
static uint8_t    s_seed[16];
static bool       s_seedValid;

static uint32_t Be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* 0x31 01 FF 05: start the secondary flash driver, crc32 follows */
Nrc_t bad_Routine_StartDriver(const uint8_t *req, uint16_t len)
{
    FblDrvEntry_t entry = (FblDrvEntry_t)((uintptr_t)s_drvRam | 1u);

    if (len != 4u)
        return NRC_INCORRECT_LENGTH;
    if (!Fbl_Unlocked())
        return NRC_SECURITY_ACCESS_DENIED;
    if ((s_drvLen == 0u) || (s_drvLen > FBL_DRV_SIZE))
        return NRC_SEQUENCE_ERROR;
    if (Crc32_Calculate(s_drvRam, s_drvLen) != Be32(req))
        return NRC_REQUEST_OUT_OF_RANGE;

    return (entry(0u, APPL_START, APPL_END - APPL_START) == STATUS_SUCCESS) ? NRC_OK : NRC_GENERAL_PROG_FAILURE; // expect: unverified-image
}

/* 0x31 01 FF 06: same, cmac follows */
Nrc_t ok_Routine_StartDriver(const uint8_t *req, uint16_t len)
{
    FblDrvEntry_t entry = (FblDrvEntry_t)((uintptr_t)s_drvRam | 1u);
    bool match = false;

    if (len != FBL_MAC_SIZE)
        return NRC_INCORRECT_LENGTH;
    if (!Fbl_Unlocked())
        return NRC_SECURITY_ACCESS_DENIED;
    if ((s_drvLen == 0u) || (s_drvLen > FBL_DRV_SIZE))
        return NRC_SEQUENCE_ERROR;
    if (CSEC_DRV_VerifyMAC(CSEC_KEY_1, s_drvRam, s_drvLen * 8u, req, 128u, &match, CSEC_TIMEOUT) != STATUS_SUCCESS)
        return NRC_CONDITIONS_NOT_CORRECT;
    if (!match)
        return NRC_REQUEST_OUT_OF_RANGE;

    return (entry(0u, APPL_START, APPL_END - APPL_START) == STATUS_SUCCESS) ? NRC_OK : NRC_GENERAL_PROG_FAILURE;
}

/* 0x27 01 */
Nrc_t bad_SecurityAccess_Seed(uint16_t len)
{
    static uint16_t rolling;
    uint32_t mix;
    uint8_t  i;

    if (len != 0u)
        return NRC_INCORRECT_LENGTH;
    LPTMR0->CNR = 0u;
    mix = (LPTMR0->CNR << 16) | ++rolling; // expect: weak-rng
    for (i = 0u; i < sizeof(s_seed); i++) {
        mix = mix * 1103515245u + 12345u;
        s_seed[i] = (uint8_t)(mix >> 16);
    }
    s_seedValid = true;
    Uds_PositiveResponse(s_seed, sizeof(s_seed));
    return NRC_OK;
}

Nrc_t ok_SecurityAccess_Seed(uint16_t len)
{
    if (len != 0u)
        return NRC_INCORRECT_LENGTH;
    s_seedValid = false;
    if (CSEC_DRV_GenerateRND(s_seed) != STATUS_SUCCESS)
        return NRC_CONDITIONS_NOT_CORRECT;
    s_seedValid = true;
    Uds_PositiveResponse(s_seed, sizeof(s_seed));
    return NRC_OK;
}

/* 0x34: dfi, alfid 0x44, address, size */
Nrc_t bad_RequestDownload(const uint8_t *req, uint16_t len)
{
    uint32_t addr, size;

    if ((len != 10u) || (req[1] != 0x44u))
        return NRC_INCORRECT_LENGTH;
    if (!Fbl_Unlocked())
        return NRC_SECURITY_ACCESS_DENIED;
    addr = Be32(&req[2]);
    size = Be32(&req[6]);
    if ((addr < APPL_START) || (size == 0u) || ((addr + size) > APPL_END)) // expect: length-overflow
        return NRC_REQUEST_OUT_OF_RANGE;

    s_dl.start = addr;
    s_dl.size = size;
    s_dl.written = 0u;
    s_dl.blockSeq = 1u;
    s_dl.state = DL_ACTIVE;
    return NRC_OK;
}

Nrc_t ok_RequestDownload(const uint8_t *req, uint16_t len)
{
    uint32_t addr, size;

    if ((len != 10u) || (req[1] != 0x44u))
        return NRC_INCORRECT_LENGTH;
    if (!Fbl_Unlocked())
        return NRC_SECURITY_ACCESS_DENIED;
    addr = Be32(&req[2]);
    size = Be32(&req[6]);
    if ((addr < APPL_START) || (addr >= APPL_END) || (size == 0u) || (size > (APPL_END - addr)))
        return NRC_REQUEST_OUT_OF_RANGE;

    s_dl.start = addr;
    s_dl.size = size;
    s_dl.written = 0u;
    s_dl.blockSeq = 1u;
    s_dl.state = DL_ACTIVE;
    return NRC_OK;
}

/*
 * 0x36 and 0x37 for a complete application.  The request for 0x37 carries the
 * trailer; its CMAC covers the application.  Version and length live in the
 * first two words of the application as well.
 */
Nrc_t bad_Transfer(uint8_t sid, const uint8_t *req, uint16_t len)
{
    ApplTrailer_t tr;
    uint32_t      n;
    bool          match = false;

    if ((s_dl.state != DL_ACTIVE) || (s_dl.start != APPL_START))
        return NRC_SEQUENCE_ERROR;

    switch (sid) {
    case 0x36u:
        if ((len < 9u) || (req[0] != s_dl.blockSeq))
            return NRC_SEQUENCE_ERROR;
        n = (uint32_t)len - 1u;
        if (((n % 8u) != 0u) || (n > (s_dl.size - s_dl.written)))
            return NRC_REQUEST_OUT_OF_RANGE;
        if ((s_dl.written == 0u) && (Be32(&req[1]) <= Fbl_InstalledVersion()))
            return NRC_CONDITIONS_NOT_CORRECT;
        if ((s_dl.written == 0u) && !Fbl_EraseAppl())
            return NRC_GENERAL_PROG_FAILURE;
        if (FLASH_DRV_Program(&g_flashSSDConfig, s_dl.start + s_dl.written, n, &req[1]) != STATUS_SUCCESS) // expect: verify-after-use
            return NRC_GENERAL_PROG_FAILURE;
        s_dl.written += n;
        s_dl.blockSeq++;
        return NRC_OK;

    case 0x37u:
        if ((len != sizeof(tr)) || (s_dl.written != s_dl.size))
            return NRC_SEQUENCE_ERROR;
        memcpy(&tr, req, sizeof(tr));
        s_dl.state = DL_IDLE;
        if (CSEC_DRV_VerifyMAC(CSEC_KEY_2, (const uint8_t *)(uintptr_t)s_dl.start, s_dl.size * 8u, tr.cmac, 128u,
                               &match, CSEC_TIMEOUT) != STATUS_SUCCESS)
            return NRC_CONDITIONS_NOT_CORRECT;
        if (!match)
            return NRC_GENERAL_PROG_FAILURE;
        s_dl.state = DL_DONE;
        return Fbl_StoreInstalledVersion(Be32((const uint8_t *)(uintptr_t)s_dl.start)) ? NRC_OK : NRC_GENERAL_PROG_FAILURE;

    default:
        return NRC_CONDITIONS_NOT_CORRECT;
    }
}
