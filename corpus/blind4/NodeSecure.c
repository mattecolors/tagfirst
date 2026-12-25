/*!
 * \file      NodeSecure.c
 *
 * \brief     Soil moisture probe: point-to-point LoRa framing and record store
 *
 * \remark    Keys are written once at commissioning and stay for the life of
 *            the probe. The probe cold-starts on every watchdog reset and
 *            battery change; RAM is not retained.
 */
#include "fw.h"

#define KEY_ID_REPORT       1
#define KEY_ID_ALARM        2
#define KEY_ID_APP_ENC      3
#define KEY_ID_APP_MAC      4
#define KEY_ID_LOG_ENC      5
#define KEY_ID_LOG_MAC      6
#define KEY_ID_ROOT         7

#define COUNTER_ID_ALARM    1
#define COUNTER_ID_APP      2

#define FRAME_HDR_LEN       9
#define FRAME_TAG_LEN       16
#define LOG_BASE_ADDR       0x00010000
#define LOG_RECORD_LEN      64
#define APP_MAX_PAYLOAD     96

typedef enum
{
    NODE_OK = 0,
    NODE_ERROR_PARAM,
    NODE_ERROR_CRYPTO,
    NODE_ERROR_NVM,
    NODE_ERROR_RADIO,
}NodeStatus_t;

typedef struct sSensorReport
{
    uint16_t Moisture[4];
    int16_t  TempCenti;
    uint16_t BatteryMv;
}SensorReport_t;

typedef struct sNodeSession
{
    uint8_t EncKey[16];
    uint8_t MacKey[16];
}NodeSession_t;

extern uint32_t NodeAddr;

static void FrameHeader( uint8_t *frame, uint8_t port, uint32_t counter )
{
    put_le32( frame, NodeAddr );
    frame[4] = port;
    put_le32( frame + 5, counter );
}

/* 13 byte CCM nonce: the frame header, zero padded */
static void FrameNonce( uint8_t nonce[13], const uint8_t *frame )
{
    memset( nonce, 0, 13 );
    memcpy( nonce, frame, FRAME_HDR_LEN );
}

NodeStatus_t bad_NodeSendReport( const SensorReport_t *report )
{
    static uint32_t upCounter = 0;
    uint8_t frame[FRAME_HDR_LEN + sizeof( SensorReport_t ) + FRAME_TAG_LEN];
    uint8_t nonce[13];
    uint8_t key[16];
    bool sealed;

    if( upCounter == UINT32_MAX )
    {
        return NODE_ERROR_CRYPTO;
    }
    if( NvmReadKey( KEY_ID_REPORT, key ) == false )
    {
        SecureWipe( key, sizeof( key ) );
        return NODE_ERROR_NVM;
    }

    upCounter++;
    FrameHeader( frame, 1, upCounter ); // expect: nonce-reuse
    FrameNonce( nonce, frame );
    sealed = AesCcmSeal( key, nonce, frame, FRAME_HDR_LEN, ( const uint8_t * )report, sizeof( *report ),
                         frame + FRAME_HDR_LEN, frame + FRAME_HDR_LEN + sizeof( *report ) );
    SecureWipe( key, sizeof( key ) );
    if( sealed == false )
    {
        return NODE_ERROR_CRYPTO;
    }
    return Radio.Send( frame, sizeof( frame ) ) ? NODE_OK : NODE_ERROR_RADIO;
}

NodeStatus_t ok_NodeSendAlarm( uint8_t alarmCode, uint16_t level )
{
    uint8_t payload[3] = { alarmCode, ( uint8_t )( level >> 8 ), ( uint8_t )level };
    uint8_t frame[FRAME_HDR_LEN + sizeof( payload ) + FRAME_TAG_LEN];
    uint8_t nonce[13];
    uint8_t key[16];
    uint32_t counter;
    bool sealed;

    if( NvmCounterNext( COUNTER_ID_ALARM, &counter ) == false )
    {
        return NODE_ERROR_NVM;
    }
    if( NvmReadKey( KEY_ID_ALARM, key ) == false )
    {
        SecureWipe( key, sizeof( key ) );
        return NODE_ERROR_NVM;
    }

    FrameHeader( frame, 2, counter );
    FrameNonce( nonce, frame );
    sealed = AesCcmSeal( key, nonce, frame, FRAME_HDR_LEN, payload, sizeof( payload ),
                         frame + FRAME_HDR_LEN, frame + FRAME_HDR_LEN + sizeof( payload ) );
    SecureWipe( key, sizeof( key ) );
    if( sealed == false )
    {
        return NODE_ERROR_CRYPTO;
    }
    return Radio.Send( frame, sizeof( frame ) ) ? NODE_OK : NODE_ERROR_RADIO;
}

static bool FrameCmac( uint8_t keyId, const uint8_t *data, uint16_t len, uint8_t mac[16] )
{
    AES_CMAC_CTX ctx;
    uint8_t key[16];
    bool ok = NvmReadKey( keyId, key );

    if( ok == true )
    {
        AES_CMAC_Init( &ctx );
        AES_CMAC_SetKey( &ctx, key );
        AES_CMAC_Update( &ctx, data, len );
        AES_CMAC_Final( mac, &ctx );
        SecureWipe( &ctx, sizeof( ctx ) );
    }
    SecureWipe( key, sizeof( key ) );
    return ok;
}

/*!
 * \brief Appends one 64 byte record to the external flash log.
 *        Layout: index[4] | record[64] | cmac[16]
 */
NodeStatus_t bad_NodeLogAppend( uint32_t index, const uint8_t record[LOG_RECORD_LEN] )
{
    uint8_t slot[4 + LOG_RECORD_LEN + 16];
    aes_context aes;
    uint8_t key[16];
    uint8_t i;

    if( index >= 4096 )
    {
        return NODE_ERROR_PARAM;
    }
    if( NvmReadKey( KEY_ID_LOG_ENC, key ) == false || aes_set_key( key, 16, &aes ) != 0 )
    {
        SecureWipe( key, sizeof( key ) );
        SecureWipe( &aes, sizeof( aes ) );
        return NODE_ERROR_NVM;
    }
    SecureWipe( key, sizeof( key ) );

    put_le32( slot, index );
    for( i = 0; i < LOG_RECORD_LEN; i += 16 )
    {
        aes_encrypt( record + i, slot + 4 + i, &aes ); // expect: weak-crypto
    }
    SecureWipe( &aes, sizeof( aes ) );

    if( FrameCmac( KEY_ID_LOG_MAC, slot, 4 + LOG_RECORD_LEN, slot + 4 + LOG_RECORD_LEN ) == false )
    {
        return NODE_ERROR_NVM;
    }
    return ExtFlashWrite( LOG_BASE_ADDR + index * 128, slot, sizeof( slot ) ) ? NODE_OK : NODE_ERROR_NVM;
}

/*!
 * \brief Application frame to the gateway: header | payload | cmac
 *        The SE has no CTR mode, so the key stream is made block by block.
 */
NodeStatus_t ok_NodeSendApp( uint8_t port, const uint8_t *payload, uint8_t size )
{
    uint8_t frame[FRAME_HDR_LEN + APP_MAX_PAYLOAD + FRAME_TAG_LEN];
    uint8_t aBlock[16] = { 0x01 };
    uint8_t sBlock[16];
    aes_context aes;
    uint8_t key[16];
    uint32_t counter;
    uint8_t i;

    if( size == 0 || size > APP_MAX_PAYLOAD )
    {
        return NODE_ERROR_PARAM;
    }
    if( NvmCounterNext( COUNTER_ID_APP, &counter ) == false )
    {
        return NODE_ERROR_NVM;
    }
    if( NvmReadKey( KEY_ID_APP_ENC, key ) == false || aes_set_key( key, 16, &aes ) != 0 )
    {
        SecureWipe( key, sizeof( key ) );
        SecureWipe( &aes, sizeof( aes ) );
        return NODE_ERROR_NVM;
    }
    SecureWipe( key, sizeof( key ) );

    FrameHeader( frame, port, counter );
    memcpy( aBlock + 1, frame, FRAME_HDR_LEN );
    for( i = 0; i < size; i++ )
    {
        if( ( i & 0x0F ) == 0 )
        {
            aBlock[15] = ( i >> 4 ) + 1;
            aes_encrypt( aBlock, sBlock, &aes );
        }
        frame[FRAME_HDR_LEN + i] = payload[i] ^ sBlock[i & 0x0F];
    }
    SecureWipe( &aes, sizeof( aes ) );
    SecureWipe( sBlock, sizeof( sBlock ) );

    if( FrameCmac( KEY_ID_APP_MAC, frame, FRAME_HDR_LEN + size, frame + FRAME_HDR_LEN + size ) == false )
    {
        return NODE_ERROR_NVM;
    }
    return Radio.Send( frame, FRAME_HDR_LEN + size + FRAME_TAG_LEN ) ? NODE_OK : NODE_ERROR_RADIO;
}

static void DeriveBlock( uint8_t block[16], uint8_t use, uint32_t joinNonce, uint16_t devNonce )
{
    memset( block, 0, 16 );
    block[0] = use;
    put_le32( block + 1, joinNonce );
    block[5] = ( uint8_t )devNonce;
    block[6] = ( uint8_t )( devNonce >> 8 );
}

NodeStatus_t bad_NodeDeriveSession( NodeSession_t *session, uint32_t joinNonce, uint16_t devNonce )
{
    uint8_t rootKey[16];
    uint8_t block[16];
    aes_context aes;

    if( NvmReadKey( KEY_ID_ROOT, rootKey ) == false || aes_set_key( rootKey, 16, &aes ) != 0 )
    {
        SecureWipe( rootKey, sizeof( rootKey ) );
        SecureWipe( &aes, sizeof( aes ) );
        return NODE_ERROR_NVM;
    }
    DeriveBlock( block, 0x01, joinNonce, devNonce );
    aes_encrypt( block, session->EncKey, &aes );
    DeriveBlock( block, 0x02, joinNonce, devNonce );
    aes_encrypt( block, session->MacKey, &aes );

    SecureWipe( &aes, sizeof( aes ) );
    return NODE_OK; // expect: secret-not-wiped
}

/*! \brief Same derivation for the relay role, which only needs the MAC key. */
NodeStatus_t ok_NodeDeriveRelay( uint8_t macKey[16], uint32_t joinNonce, uint16_t devNonce )
{
    NodeStatus_t status = NODE_ERROR_NVM;
    uint8_t rootKey[16];
    uint8_t block[16];
    aes_context aes;

    if( NvmReadKey( KEY_ID_ROOT, rootKey ) == true && aes_set_key( rootKey, 16, &aes ) == 0 )
    {
        DeriveBlock( block, 0x12, joinNonce, devNonce );
        aes_encrypt( block, macKey, &aes );
        status = NODE_OK;
    }
    SecureWipe( rootKey, sizeof( rootKey ) );
    SecureWipe( &aes, sizeof( aes ) );
    return status;
}
