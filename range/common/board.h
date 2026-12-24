/* Memory map and wire formats shared by the bootloader variants. */
#pragma once
#include "hal.h"

#define KEYSTORE_ADDR 0x0800C000
#define CONFIG_ADDR 0x0800E000
#define VERSION_ADDR 0x0800F000
#define TX_COUNTER_ADDR 0x0800F800
#define APP_ADDR 0x08010000
#define RECOVERY_SLOT_ADDR 0x08020000
#define PLUGIN_SLOT_ADDR 0x08030000
#define STAGING_ADDR 0x08040000
#define EXT_CARD_ADDR 0x90000000

#define IMAGE_MAX 8192
#define NOTES_MAX 64
#define CHUNK 256
#define MAGIC 0x31444C42 /* "BLD1" */

#define ST_OK 0
#define ST_ERR 1

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t version;
    uint32_t fw_len;
    uint32_t notes_len;
    uint8_t nonce[16];
    uint8_t sig[64]; /* over everything before it, the notes and the ciphertext */
} update_hdr_t;

typedef struct __attribute__((packed)) {
    uint32_t magic;
    uint32_t len;
    uint8_t sig[64]; /* over the image that follows */
} image_hdr_t;

typedef struct __attribute__((packed)) {
    uint16_t max_altitude_m;
    uint16_t geofence_m;
    uint8_t arm_without_gps;
    uint8_t reserved[11];
} flight_config_t;

/* Written once when the unit is provisioned. */
typedef struct __attribute__((packed)) {
    uint8_t update_pub[64];
    uint8_t image_key[16];
    uint8_t config_key[16];
    uint8_t config_mac_key[32];
    uint8_t telemetry_key[16];
    uint8_t telemetry_mac_key[32];
    uint8_t unlock_key[32];
    uint8_t pin_salt[16];
} keystore_t;

extern keystore_t keys;

void reply(uint8_t status);
int update_from_uart(void);
int update_from_card(void);
int recovery_from_uart(void);
int plugin_from_uart(void);
void plugin_start(void);
int config_from_uart(void);
void telemetry_send(void);
int debug_unlock(void);
int maintenance_login(void);
void flight_log_read(void);
