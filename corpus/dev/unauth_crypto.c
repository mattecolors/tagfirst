#include "fw.h"

#define CONFIG_ADDR 0x1007C000
#define MSG_MAX 256

static uint32_t max_altitude;

void bad_ctr_to_flash(Aes *aes) {
    uint8_t ct[64], pt[64];
    uart_read_bytes(0, ct, sizeof(ct), 100);
    wc_AesCtrEncrypt(aes, pt, ct, sizeof(pt));
    flash_simple_write(CONFIG_ADDR, pt, sizeof(pt)); // expect: unauth-crypto
}

void bad_cbc_acted_on(mbedtls_aes_context *aes) {
    uint8_t iv[16], ct[32], pt[32];
    MXC_UART_ReadRXFIFO(MXC_UART0, iv, 16);
    MXC_UART_ReadRXFIFO(MXC_UART0, ct, 32);
    mbedtls_aes_crypt_cbc(aes, 0, 32, iv, ct, pt);
    max_altitude = pt[0] | pt[1] << 8; // expect: unauth-crypto
}

void bad_sent_without_tag(Aes *aes, const uint8_t *status) {
    uint8_t packet[64];
    wc_AesCtrEncrypt(aes, packet, status, sizeof(packet));
    uart_send(packet, sizeof(packet)); // expect: unauth-crypto
}

void bad_gcm_used_before_result(Aes *aes) {
    uint8_t ct[64], pt[64], iv[12], tag[16];
    uart_read_bytes(0, iv, 12, 100);
    uart_read_bytes(0, tag, 16, 100);
    uart_read_bytes(0, ct, 64, 100);
    int ret = wc_AesGcmDecrypt(aes, pt, ct, 64, iv, 12, tag, 16, NULL, 0);
    max_altitude = pt[0]; // expect: unauth-crypto
    if (ret != 0)
        max_altitude = 0;
}

int ok_gcm(Aes *aes) {
    uint8_t ct[64], pt[64], iv[12], tag[16];
    uart_read_bytes(0, iv, 12, 100);
    uart_read_bytes(0, tag, 16, 100);
    uart_read_bytes(0, ct, 64, 100);
    if (wc_AesGcmDecrypt(aes, pt, ct, 64, iv, 12, tag, 16, NULL, 0) != 0)
        return -1;
    max_altitude = pt[0];
    flash_simple_write(CONFIG_ADDR, pt, sizeof(pt));
    return 0;
}

int ok_encrypt_then_mac(Aes *aes, Hmac *mac) {
    uint8_t ct[64], pt[64], tag[32], want[32];
    uart_read_bytes(0, ct, sizeof(ct), 100);
    uart_read_bytes(0, tag, sizeof(tag), 100);
    wc_HmacUpdate(mac, ct, sizeof(ct));
    wc_HmacFinal(mac, want);
    if (ConstantCompare(want, tag, 32) != 0)
        return -1;
    wc_AesCtrEncrypt(aes, pt, ct, sizeof(pt));
    flash_simple_write(CONFIG_ADDR, pt, sizeof(pt));
    return 0;
}

void ok_sent_with_mac(Aes *aes, Hmac *mac, const uint8_t *status) {
    uint8_t packet[96];
    wc_AesCtrEncrypt(aes, packet, status, 64);
    wc_HmacUpdate(mac, packet, 64);
    wc_HmacFinal(mac, packet + 64);
    uart_send(packet, sizeof(packet));
}

void ok_own_storage(Aes *aes) {
    uint8_t ct[32], pt[32];
    MXC_FLC_Read(CONFIG_ADDR, ct, sizeof(ct));
    wc_AesCtrEncrypt(aes, pt, ct, sizeof(pt));
    max_altitude = pt[0];
}
