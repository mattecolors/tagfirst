/*
 * pump_link.c
 *
 * Infusion pump, radio link to the handheld and to the glucose sensor.
 * Coding rules: MISRA C:2012 with project deviations D-04 (packed structs)
 * and D-11 (early return on argument checks).
 */
#include "fw.h"

#define PUMP_MAC_LEN            (16u)
#define PUMP_KEY_LEN            (16u)
#define PUMP_ECDH_LEN           (32u)
#define PUMP_PEER_PUB_LEN       (65u)
#define PUMP_BOLUS_MAX_UU       (25000000u)     /* 25 U */
#define PUMP_GLUCOSE_SLOTS      (96u)           /* 24 h at 15 min */
#define PUMP_KETONE_SLOTS       (24u)
#define PUMP_ALARM_LINK         (0x0201u)

#define PUMP_CMD_BOLUS          (0x31u)
#define PUMP_CMD_SUSPEND        (0x32u)

typedef struct PACKED
{
    uint8_t  cmd;
    uint32_t seq;
    uint32_t doseMicroUnits;
    uint8_t  mac[PUMP_MAC_LEN];
} Pump_CommandType;

typedef struct PACKED
{
    uint8_t  slot;
    uint16_t mgPerDl;
    uint8_t  trend;
} Pump_SampleType;

typedef struct
{
    uint32_t rxFrames;
    uint32_t rejected;
} Pump_LinkStatsType;

extern void Motor_Stop(void);

static psa_key_id_t       g_linkKey;
static uint32_t           g_lastSeq;
static Pump_LinkStatsType g_stats;
static uint16_t           g_glucose[PUMP_GLUCOSE_SLOTS];
static uint16_t           g_ketone[PUMP_KETONE_SLOTS];

static psa_status_t Pump_CheckDose(const Pump_CommandType *cmd)
{
    psa_status_t status = PSA_SUCCESS;

    if ((cmd->seq <= g_lastSeq) || (cmd->doseMicroUnits == 0u) || (cmd->doseMicroUnits > PUMP_BOLUS_MAX_UU))
    {
        status = PSA_ERROR_INVALID_ARGUMENT;
    }
    return status;
}

psa_status_t bad_Pump_HandleBolus(const Pump_CommandType *cmd)
{
    psa_status_t status;

    if ((cmd == NULL) || (cmd->cmd != PUMP_CMD_BOLUS))
    {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    g_stats.rxFrames++;
    status = psa_mac_verify(g_linkKey, PSA_ALG_CMAC, (const uint8_t *)cmd, offsetof(Pump_CommandType, mac), cmd->mac, PUMP_MAC_LEN); // expect: verify-ignored
    status = Pump_CheckDose(cmd);
    if (status == PSA_SUCCESS)
    {
        g_lastSeq = cmd->seq;
        Motor_StartBolus(cmd->doseMicroUnits);
    }
    else
    {
        g_stats.rejected++;
        Alarm_Raise(PUMP_ALARM_LINK);
    }
    return status;
}

psa_status_t ok_Pump_HandleSuspend(const Pump_CommandType *cmd)
{
    psa_status_t status;

    if ((cmd == NULL) || (cmd->cmd != PUMP_CMD_SUSPEND))
    {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    g_stats.rxFrames++;
    status = psa_mac_verify(g_linkKey, PSA_ALG_CMAC, (const uint8_t *)cmd, offsetof(Pump_CommandType, mac), cmd->mac, PUMP_MAC_LEN);
    if ((status == PSA_SUCCESS) && (cmd->seq <= g_lastSeq))
    {
        status = PSA_ERROR_INVALID_ARGUMENT;
    }
    if (status == PSA_SUCCESS)
    {
        g_lastSeq = cmd->seq;
        Motor_Stop();
    }
    else
    {
        g_stats.rejected++;
        Alarm_Raise(PUMP_ALARM_LINK);
    }
    return status;
}

/* Sensor back-fill after a radio gap. The sensor numbers the slots. */
bool bad_Pump_StoreGlucose(const uint8_t *data, size_t len)
{
    Pump_SampleType sample;

    if ((data == NULL) || (len != sizeof(sample)))
    {
        return false;
    }
    (void)memcpy(&sample, data, sizeof(sample));
    if ((sample.mgPerDl < 20u) || (sample.mgPerDl > 600u))
    {
        return false;
    }
    g_glucose[sample.slot] = sample.mgPerDl; // expect: tainted-length
    return true;
}

bool ok_Pump_StoreKetone(const uint8_t *data, size_t len)
{
    Pump_SampleType sample;

    if ((data == NULL) || (len != sizeof(sample)))
    {
        return false;
    }
    (void)memcpy(&sample, data, sizeof(sample));
    if (sample.mgPerDl > 180u)
    {
        return false;
    }
    /* the ketone sensor counts quarter hours, one slot here is one hour */
    g_ketone[(sample.slot / 4u) % PUMP_KETONE_SLOTS] = sample.mgPerDl;
    return true;
}

/*
 * Pairing, last step. The user has compared the six digits on both screens,
 * so the peer key is the right one.
 */
psa_status_t bad_Pump_FinishPairing(psa_key_id_t ownKey, const uint8_t peerPub[PUMP_PEER_PUB_LEN])
{
    uint8_t      shared[PUMP_ECDH_LEN];
    uint8_t      linkKey[PUMP_KEY_LEN];
    size_t       sharedLen = 0u;
    psa_status_t status;

    status = psa_raw_key_agreement(PSA_ALG_ECDH, ownKey, peerPub, PUMP_PEER_PUB_LEN, shared, sizeof(shared), &sharedLen);
    if (status != PSA_SUCCESS)
    {
        mbedtls_platform_zeroize(shared, sizeof(shared));
        return status;
    }

    status = Crypto_HkdfSha256(shared, sharedLen, "pump-link-v2", linkKey, sizeof(linkKey));
    mbedtls_platform_zeroize(shared, sizeof(shared));
    if (status != PSA_SUCCESS)
    {
        mbedtls_platform_zeroize(linkKey, sizeof(linkKey));
        return status;
    }

    status = psa_import_key(&g_cmacKeyAttr, linkKey, sizeof(linkKey), &g_linkKey);
    if (status != PSA_SUCCESS)
    {
        Alarm_Raise(PUMP_ALARM_LINK);
        return status; // expect: secret-not-wiped
    }

    g_lastSeq = 0u;
    mbedtls_platform_zeroize(linkKey, sizeof(linkKey));
    return PSA_SUCCESS;
}

/* The sensor pairs the same way but its key goes to the caller's handle. */
psa_status_t ok_Pump_FinishSensorPairing(psa_key_id_t ownKey, const uint8_t peerPub[PUMP_PEER_PUB_LEN], psa_key_id_t *sensorKey)
{
    uint8_t      shared[PUMP_ECDH_LEN];
    uint8_t      linkKey[PUMP_KEY_LEN];
    size_t       sharedLen = 0u;
    psa_status_t status;

    status = psa_raw_key_agreement(PSA_ALG_ECDH, ownKey, peerPub, PUMP_PEER_PUB_LEN, shared, sizeof(shared), &sharedLen);
    if (status == PSA_SUCCESS)
    {
        status = Crypto_HkdfSha256(shared, sharedLen, "pump-cgm-v1", linkKey, sizeof(linkKey));
    }
    if (status == PSA_SUCCESS)
    {
        status = psa_import_key(&g_cmacKeyAttr, linkKey, sizeof(linkKey), sensorKey);
    }

    mbedtls_platform_zeroize(shared, sizeof(shared));
    mbedtls_platform_zeroize(linkKey, sizeof(linkKey));
    return status;
}
