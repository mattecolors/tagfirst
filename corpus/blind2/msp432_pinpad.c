//*****************************************************************************
//
// msp432_pinpad.c - PIN pad for the petrol pump retrofit kit
//
// MSP432P401R, DriverLib, wolfCrypt.  The host is the pump computer on RS-485.
//
//*****************************************************************************
#include "fw.h"

#define PP_OK               0
#define PP_ERR_IO          -1
#define PP_ERR_AUTH        -2
#define PP_ERR_FORMAT      -3
#define PP_ERR_CRYPTO      -4

#define APPLET_FLASH       0x00030000u
#define APPLET_MAX         8192u
#define APPLET_CHUNK       64u
#define FLASH_SECTOR       4096u
#define VAULT_PBKDF_ROUNDS 120000
#define LOGIN_MAX          32

typedef struct
{
    uint8_t  salt[16];
    uint8_t  iv[12];
    uint8_t  tag[16];
    uint8_t  blob[96];
} VaultRecord;

typedef struct
{
    uint32_t magic;
    uint32_t version;
    uint32_t length;
    uint8_t  mac[32];
} AppletHeader;

extern bool     eepromRead(uint16_t addr, void *dst, uint16_t len);
extern int      hostReadLine(char *dst, int cap);
extern bool     hostReadChallenge(uint8_t chal[16], uint8_t answer[32]);
extern const uint8_t *infoDeviceSecret(void);       // 32 bytes, INFO flash, JTAG locked
extern const uint8_t *infoAppletKey(void);          // 32 bytes
extern uint32_t appletVersion(void);
extern bool     appletVersionStore(uint32_t version);
extern char     g_servicePassword[LOGIN_MAX + 1];

static bool bytesEqual(const uint8_t *a, const uint8_t *b, size_t n)
{
    volatile uint8_t d = 0;

    while (n--)
    {
        d |= *a++ ^ *b++;
    }
    return d == 0;
}

static int hmacParts(const uint8_t *key, const void *a, word32 aLen, const void *b, word32 bLen, uint8_t out[32])
{
    Hmac h;
    int  rc = wc_HmacInit(&h, NULL, INVALID_DEVID);

    if (rc == 0) rc = wc_HmacSetKey(&h, WC_SHA256, key, 32);
    if (rc == 0) rc = wc_HmacUpdate(&h, a, aLen);
    if (rc == 0 && bLen != 0) rc = wc_HmacUpdate(&h, b, bLen);
    if (rc == 0) rc = wc_HmacFinal(&h, out);
    wc_HmacFree(&h);
    return rc;
}

static int vaultDecrypt(const VaultRecord *rec, const uint8_t key[32], uint8_t out[96])
{
    Aes aes;
    int rc = wc_AesInit(&aes, NULL, INVALID_DEVID);

    if (rc != 0) return PP_ERR_CRYPTO;
    rc = wc_AesGcmSetKey(&aes, key, 32);
    if (rc == 0)
    {
        rc = wc_AesGcmDecrypt(&aes, out, rec->blob, sizeof(rec->blob), rec->iv, sizeof(rec->iv),
                              rec->tag, sizeof(rec->tag), rec->salt, sizeof(rec->salt));
    }
    wc_AesFree(&aes);
    return rc == 0 ? PP_OK : PP_ERR_AUTH;
}

//! Opens the vault with the PIN the attendant typed.
int bad_vaultOpen(const VaultRecord *rec, const char *pin, uint8_t out[96])
{
    wc_Sha256 sha;
    uint8_t   key[32];
    int       rc = wc_InitSha256(&sha);

    if (rc == 0) rc = wc_Sha256Update(&sha, rec->salt, sizeof(rec->salt));
    if (rc == 0) rc = wc_Sha256Update(&sha, (const byte *)pin, (word32)strlen(pin)); // expect: weak-kdf
    if (rc == 0) rc = wc_Sha256Final(&sha, key);
    wc_Sha256Free(&sha);

    rc = (rc == 0) ? vaultDecrypt(rec, key, out) : PP_ERR_CRYPTO;
    wc_ForceZero(key, sizeof(key));
    return rc;
}

int ok_vaultOpen(const VaultRecord *rec, const char *pin, uint8_t out[96])
{
    uint8_t stretched[32], key[32];
    int     rc;

    rc = wc_PBKDF2(stretched, (const byte *)pin, (int)strlen(pin), rec->salt, sizeof(rec->salt),
                   VAULT_PBKDF_ROUNDS, sizeof(stretched), WC_SHA256);
    if (rc == 0) rc = hmacParts(infoDeviceSecret(), stretched, sizeof(stretched), NULL, 0, key);

    rc = (rc == 0) ? vaultDecrypt(rec, key, out) : PP_ERR_CRYPTO;
    wc_ForceZero(stretched, sizeof(stretched));
    wc_ForceZero(key, sizeof(key));
    return rc;
}

//! "LOGIN" on the service port, next line is the password.
int bad_serviceLogin(void)
{
    char line[LOGIN_MAX + 1];
    int  n = hostReadLine(line, sizeof(line));
    int  rc = PP_ERR_AUTH;

    if (n > 0 && g_servicePassword[0] != '\0' && strcmp(line, g_servicePassword) == 0) // expect: timing-compare
    {
        rc = PP_OK;
    }
    wc_ForceZero(line, sizeof(line));
    return rc;
}

int ok_serviceLogin(void)
{
    char line[LOGIN_MAX + 1], want[LOGIN_MAX + 1];
    int  n, rc;

    memset(line, 0, sizeof(line));
    n = hostReadLine(line, sizeof(line));
    if (n >= 0 && n < (int)sizeof(line))
    {
        memset(line + n, 0, sizeof(line) - (size_t)n);
    }
    memcpy(want, g_servicePassword, sizeof(want));
    rc = bytesEqual((const uint8_t *)line, (const uint8_t *)want, sizeof(want)) && n > 0 ? PP_OK : PP_ERR_AUTH;
    wc_ForceZero(line, sizeof(line));
    wc_ForceZero(want, sizeof(want));
    return rc;
}

//! Checks that the thing on the other end of the bus is a pump computer.
int bad_hostAuthenticate(void)
{
    static const char pairing[] = "pp7-RUBICON-forecourt-0419-x2vQ"; // expect: hardcoded-key
    uint8_t chal[16], answer[32], want[32], k[32] = { 0 };
    int     rc;

    if (!hostReadChallenge(chal, answer)) return PP_ERR_IO;
    memcpy(k, pairing, sizeof(pairing));
    rc = hmacParts(k, chal, sizeof(chal), "host", 4, want);
    wc_ForceZero(k, sizeof(k));
    if (rc != 0) return PP_ERR_CRYPTO;
    return bytesEqual(want, answer, sizeof(want)) ? PP_OK : PP_ERR_AUTH;
}

static bool appletProgram(uint32_t offs, uint8_t *src, uint32_t len)
{
    if (offs % FLASH_SECTOR == 0 && !FlashCtl_eraseSector(APPLET_FLASH + offs)) return false;
    return FlashCtl_programMemory(src, (void *)(uintptr_t)(APPLET_FLASH + offs), len);
}

static bool appletHeaderOk(const AppletHeader *hdr)
{
    return hdr->magic == 0x504C5041u && hdr->length != 0 && hdr->length <= APPLET_MAX &&
           hdr->version > appletVersion();
}

//! The applet is native code for the display dialogs, delivered on an I2C EEPROM key.
int bad_appletInstall(void)
{
    AppletHeader hdr;
    Hmac         h;
    uint8_t      buf[APPLET_CHUNK], mac[32];
    uint32_t     pos, n;
    int          rc;

    if (!eepromRead(0, &hdr, sizeof(hdr))) return PP_ERR_IO;
    if (!appletHeaderOk(&hdr)) return PP_ERR_FORMAT;

    rc = wc_HmacInit(&h, NULL, INVALID_DEVID);
    if (rc == 0) rc = wc_HmacSetKey(&h, WC_SHA256, infoAppletKey(), 32);
    if (rc == 0) rc = wc_HmacUpdate(&h, (const byte *)&hdr, offsetof(AppletHeader, mac));
    for (pos = 0; rc == 0 && pos < hdr.length; pos += n)
    {
        n = hdr.length - pos > sizeof(buf) ? sizeof(buf) : hdr.length - pos;
        rc = eepromRead((uint16_t)(sizeof(hdr) + pos), buf, (uint16_t)n) ? wc_HmacUpdate(&h, buf, n) : PP_ERR_IO;
    }
    if (rc == 0) rc = wc_HmacFinal(&h, mac);
    wc_HmacFree(&h);
    if (rc != 0) return PP_ERR_CRYPTO;
    if (!bytesEqual(mac, hdr.mac, sizeof(mac))) return PP_ERR_AUTH;

    for (pos = 0; pos < hdr.length; pos += n)
    {
        n = hdr.length - pos > sizeof(buf) ? sizeof(buf) : hdr.length - pos;
        if (!eepromRead((uint16_t)(sizeof(hdr) + pos), buf, (uint16_t)n) || !appletProgram(pos, buf, n)) // expect: verify-toctou
        {
            return PP_ERR_IO;
        }
    }
    return appletVersionStore(hdr.version) ? PP_OK : PP_ERR_IO;
}

int ok_appletInstall(void)
{
    static uint8_t image[APPLET_MAX];
    AppletHeader   hdr;
    uint8_t        mac[32];
    uint32_t       pos, n;

    if (!eepromRead(0, &hdr, sizeof(hdr))) return PP_ERR_IO;
    if (!appletHeaderOk(&hdr)) return PP_ERR_FORMAT;
    if (!eepromRead(sizeof(hdr), image, (uint16_t)hdr.length)) return PP_ERR_IO;

    if (hmacParts(infoAppletKey(), &hdr, offsetof(AppletHeader, mac), image, hdr.length, mac) != 0)
    {
        return PP_ERR_CRYPTO;
    }
    if (!bytesEqual(mac, hdr.mac, sizeof(mac))) return PP_ERR_AUTH;

    for (pos = 0; pos < hdr.length; pos += n)
    {
        n = hdr.length - pos > APPLET_CHUNK ? APPLET_CHUNK : hdr.length - pos;
        if (!appletProgram(pos, image + pos, n)) return PP_ERR_IO;
    }
    return appletVersionStore(hdr.version) ? PP_OK : PP_ERR_IO;
}
