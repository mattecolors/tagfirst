/**********************************************************************************************************************
 *  FILE DESCRIPTION
 *  -------------------------------------------------------------------------------------------------------------------
 *         File:  FblUds.c
 *       Module:  Flash bootloader, diagnostic services (door zone controller)
 *  Description:  SecurityAccess seed, flash driver activation, dependency check and bank switch
 *  Constraints:  Application lives in bank A or B. Downloads always go to the bank that is not running.
 *********************************************************************************************************************/
#include "fw.h"

#define FBL_JOB_SIG_DRV                 (3u)
#define FBL_JOB_SIG_APP                 (4u)
#define FBL_JOB_RNG                     (7u)
#define FBL_SEED_LEN                    (16u)
#define FBL_SIG_LEN                     (64u)
#define FBL_DRV_MAGIC                   (0x46445256u)
#define FBL_DRV_RAM_SIZE                (0x2000u)
#define FBL_APP_MAGIC                   (0x41505031u)
#define FBL_BANK_SIZE                   (0x00080000u)

#define FBL_NRC_CONDITIONS              (0x22u)
#define FBL_NRC_SEQUENCE                (0x24u)
#define FBL_NRC_PROGRAMMING             (0x72u)
#define FBL_DTC_CRYPTO                  (0x0451u)

typedef struct
{
    uint32 Magic;
    uint32 Length;                                       /* header and code, signature follows */
    Std_ReturnType (*Init)(uint32 cpuClockHz);
    Std_ReturnType (*Erase)(uint32 addr, uint32 len);
    Std_ReturnType (*Program)(uint32 addr, const uint8 *src, uint32 len);
} Fbl_DrvHeaderType;

typedef struct
{
    uint32 Magic;
    uint32 SwVersion;
    uint32 Length;                                       /* header and code, signature follows */
    uint32 Reserved;
} Fbl_AppHeaderType;

typedef struct
{
    uint8   Seed[FBL_SEED_LEN];
    boolean SeedValid;
    uint8   Level;
    uint8   AttemptsLeft;
} Fbl_SaStateType;

extern const uint32 Fbl_CpuClockHz;

/* filled by TransferData */
static union
{
    Fbl_DrvHeaderType Hdr;
    uint8             Raw[FBL_DRV_RAM_SIZE];
} Fbl_DrvRam;

static const Fbl_DrvHeaderType *Fbl_ActiveDrv = NULL_PTR;
static Fbl_SaStateType          Fbl_Sa;

static boolean Fbl_DrvHeaderPlausible(void)
{
    return ((Fbl_DrvRam.Hdr.Magic == FBL_DRV_MAGIC) &&
            (Fbl_DrvRam.Hdr.Length > sizeof(Fbl_DrvHeaderType)) &&
            (Fbl_DrvRam.Hdr.Length <= (FBL_DRV_RAM_SIZE - FBL_SIG_LEN))) ? TRUE : FALSE;
}

/* RoutineControl 0x0301 startRoutine, returns the NRC or 0 */
uint8 bad_Fbl_ActivateDriver(void)
{
    Crypto_VerifyResultType verify = CRYPTO_E_VER_NOT_OK;

    Fbl_ActiveDrv = NULL_PTR;
    if (Fbl_DrvHeaderPlausible() == FALSE)
    {
        return FBL_NRC_CONDITIONS;
    }
    if (Fbl_DrvRam.Hdr.Init(Fbl_CpuClockHz) != E_OK) // expect: verify-after-use
    {
        return FBL_NRC_PROGRAMMING;
    }
    if ((Csm_SignatureVerify(FBL_JOB_SIG_DRV, Fbl_DrvRam.Raw, Fbl_DrvRam.Hdr.Length,
                             &Fbl_DrvRam.Raw[Fbl_DrvRam.Hdr.Length], FBL_SIG_LEN, &verify) != E_OK) ||
        (verify != CRYPTO_E_VER_OK))
    {
        (void)memset(&Fbl_DrvRam, 0, sizeof(Fbl_DrvRam));
        return FBL_NRC_PROGRAMMING;
    }
    Fbl_ActiveDrv = &Fbl_DrvRam.Hdr;
    return 0u;
}

/* RoutineControl 0x0302, second source flash part with its own driver */
uint8 ok_Fbl_ActivateDriverAlt(void)
{
    Crypto_VerifyResultType verify = CRYPTO_E_VER_NOT_OK;

    Fbl_ActiveDrv = NULL_PTR;
    if (Fbl_DrvHeaderPlausible() == FALSE)
    {
        return FBL_NRC_CONDITIONS;
    }
    if ((Csm_SignatureVerify(FBL_JOB_SIG_DRV, Fbl_DrvRam.Raw, Fbl_DrvRam.Hdr.Length,
                             &Fbl_DrvRam.Raw[Fbl_DrvRam.Hdr.Length], FBL_SIG_LEN, &verify) != E_OK) ||
        (verify != CRYPTO_E_VER_OK))
    {
        (void)memset(&Fbl_DrvRam, 0, sizeof(Fbl_DrvRam));
        return FBL_NRC_PROGRAMMING;
    }
    if (Fbl_DrvRam.Hdr.Init(Fbl_CpuClockHz) != E_OK)
    {
        return FBL_NRC_PROGRAMMING;
    }
    Fbl_ActiveDrv = &Fbl_DrvRam.Hdr;
    return 0u;
}

/* Header and signature check of a bank. Hands out the header when both are fine. */
static Std_ReturnType Fbl_CheckBank(uint8 bank, const Fbl_AppHeaderType **hdr)
{
    const uint8 *base = Bank_GetBase(bank);
    const Fbl_AppHeaderType *h = (const Fbl_AppHeaderType *)base;
    Crypto_VerifyResultType verify = CRYPTO_E_VER_NOT_OK;

    if ((h->Magic != FBL_APP_MAGIC) || (h->Length <= sizeof(*h)) || (h->Length > (FBL_BANK_SIZE - FBL_SIG_LEN)))
    {
        return E_NOT_OK;
    }
    if (Csm_SignatureVerify(FBL_JOB_SIG_APP, base, h->Length, &base[h->Length], FBL_SIG_LEN, &verify) != E_OK)
    {
        return E_NOT_OK;
    }
    if (verify != CRYPTO_E_VER_OK)
    {
        return E_NOT_OK;
    }
    *hdr = h;
    return E_OK;
}

/* RoutineControl 0xFF01 checkProgrammingDependencies. resp gets the version that will run next. */
uint8 bad_Fbl_CheckDependencies(uint8 *resp)
{
    const Fbl_AppHeaderType *next = NULL_PTR;
    uint8 bank = (uint8)(Bank_GetActive() ^ 1u);

    if (Fbl_CheckBank(bank, &next) != E_OK)
    {
        return FBL_NRC_PROGRAMMING;
    }
    put_be32(resp, next->SwVersion);
    if (Bank_Activate(bank) != E_OK) // expect: rollback
    {
        return FBL_NRC_PROGRAMMING;
    }
    return 0u;
}

/* Same routine for variants with the anti-theft function. */
uint8 ok_Fbl_CheckDependenciesAt(uint8 *resp)
{
    const Fbl_AppHeaderType *next = NULL_PTR;
    const uint8 active = Bank_GetActive();
    const Fbl_AppHeaderType *running = (const Fbl_AppHeaderType *)Bank_GetBase(active);
    uint8 bank = (uint8)(active ^ 1u);

    if (Fbl_CheckBank(bank, &next) != E_OK)
    {
        return FBL_NRC_PROGRAMMING;
    }
    /* re-flashing the same version is allowed, workshops do that */
    if (next->SwVersion < running->SwVersion)
    {
        return FBL_NRC_CONDITIONS;
    }
    put_be32(resp, next->SwVersion);
    return (Bank_Activate(bank) == E_OK) ? 0u : FBL_NRC_PROGRAMMING;
}

/* SecurityAccess 0x11 requestSeed. resp has room for the seed. */
uint8 bad_Fbl_RequestSeed(uint8 *resp, uint16 *respLen)
{
    uint32 len = FBL_SEED_LEN;

    if (Fbl_Sa.AttemptsLeft == 0u)
    {
        return FBL_NRC_SEQUENCE;
    }
    (void)Csm_RandomGenerate(FBL_JOB_RNG, Fbl_Sa.Seed, &len); // expect: rng-ignored
    Fbl_Sa.Level = 0x11u;
    Fbl_Sa.SeedValid = TRUE;
    (void)memcpy(resp, Fbl_Sa.Seed, FBL_SEED_LEN);
    *respLen = FBL_SEED_LEN;
    return 0u;
}

/* SecurityAccess 0x13, end of line level */
uint8 ok_Fbl_RequestSeedEol(uint8 *resp, uint16 *respLen)
{
    uint32 len = FBL_SEED_LEN;

    Fbl_Sa.SeedValid = FALSE;
    if (Fbl_Sa.AttemptsLeft == 0u)
    {
        return FBL_NRC_SEQUENCE;
    }
    if ((Csm_RandomGenerate(FBL_JOB_RNG, Fbl_Sa.Seed, &len) != E_OK) || (len != FBL_SEED_LEN))
    {
        Dem_ReportErrorStatus(FBL_DTC_CRYPTO, 1u);
        return FBL_NRC_CONDITIONS;
    }
    Fbl_Sa.Level = 0x13u;
    Fbl_Sa.SeedValid = TRUE;
    (void)memcpy(resp, Fbl_Sa.Seed, FBL_SEED_LEN);
    *respLen = FBL_SEED_LEN;
    return 0u;
}
