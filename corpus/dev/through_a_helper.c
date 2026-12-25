/* The same mistakes, one step removed: a constant passed down, an answer overwritten, a file read twice. */
#include "fw.h"

typedef struct file FIL;
int f_read(FIL *f, void *buf, uint32_t n, uint32_t *got);
void note(const char *fmt, ...);
int next_step(void);
int run_cipher(int mode, const uint8_t *key, const uint8_t *in, uint8_t *out, uint32_t n);
int release_sig_ok(const uint8_t *digest, const uint8_t *sig);
#define MODE_AES_ECB 0
#define MODE_AES_CTR 2
#define show_text(msg) radio_send(msg, strlen(msg))

extern const uint8_t g_key[16], g_pub[64];
static uint8_t s_block[512];
static struct { mbedtls_sha256_context sha; uint32_t at; } s_update;

static int seal(uint32_t counter, const uint8_t *in, uint8_t *out, uint8_t *tag, mbedtls_gcm_context *gcm) {
    uint8_t iv[12] = {0};
    memcpy(iv, &counter, sizeof(counter));
    return mbedtls_gcm_crypt_and_tag(gcm, MBEDTLS_GCM_ENCRYPT, 16, iv, 12, NULL, 0, in, out, 16, tag);
}

int bad_counter_is_always_zero(mbedtls_gcm_context *gcm, const uint8_t *in, uint8_t *out, uint8_t *tag) {
    return seal(0, in, out, tag, gcm); // expect: nonce-reuse
}

int bad_answer_overwritten(const uint8_t *digest, const uint8_t *sig) {
    int err;
    err = uECC_verify(g_pub, digest, 32, sig, uECC_secp256r1()) ? 0 : 4; // expect: verify-ignored
    err = next_step();
    return err;
}

int ok_answer_tested(const uint8_t *digest, const uint8_t *sig) {
    int err;
    err = uECC_verify(g_pub, digest, 32, sig, uECC_secp256r1()) ? 0 : 4;
    if (err)
        return err;
    err = next_step();
    return err;
}

int bad_mode_from_a_constant(const uint8_t *in, uint8_t *out) {
    return run_cipher(MODE_AES_ECB, g_key, in, out, 256); // expect: weak-crypto
}

int ok_other_mode(const uint8_t *in, uint8_t *out) {
    return run_cipher(MODE_AES_CTR, g_key, in, out, 256);
}

int ok_one_block_builds_other_modes(const uint8_t *in, uint8_t *out) {
    return run_cipher(MODE_AES_ECB, g_key, in, out, 16);
}

void bad_text_as_format(int n) {
    char line[32];
    snprintf(line, sizeof(line), "%d%% done", n);
    note(line); // expect: format-string
}

void ok_text_as_argument(int n) {
    char line[32];
    snprintf(line, sizeof(line), "%d%% done", n);
    note("%s", line);
}

void ok_own_macro_takes_plain_text(int n) {
    char line[32];
    snprintf(line, sizeof(line), "%d%% done", n);
    show_text(line);
}

int bad_reads_the_file_again(FIL *f) {
    uint8_t digest[32], sig[64];
    uint32_t got;
    if (f_read(f, s_block, sizeof(s_block), &got) != 0 || got != sizeof(s_block))
        return -1;
    mbedtls_sha256(s_block, sizeof(s_block), digest, 0);
    if (f_read(f, sig, sizeof(sig), &got) != 0 || got != sizeof(sig) || release_sig_ok(digest, sig) != 1)
        return -2;
    if (f_read(f, s_block, sizeof(s_block), &got) != 0 || got != sizeof(s_block))
        return -3;
    flash_simple_write(APP_ADDR, s_block, sizeof(s_block)); // expect: verify-toctou
    return 0;
}

int bad_update_block(const uint8_t *packet, uint32_t len) {
    if (len != sizeof(s_block))
        return -1;
    mbedtls_sha256_update(&s_update.sha, packet, len);
    flash_simple_write(APP_ADDR + s_update.at, packet, len); // expect: verify-after-use
    s_update.at += len;
    return 0;
}

int update_done(const uint8_t *sig) {
    uint8_t digest[32];
    mbedtls_sha256_finish(&s_update.sha, digest);
    return release_sig_ok(digest, sig) == 1 ? 0 : -1;
}

int bad_takes_message_apart(const uint8_t *f, uint32_t n) {
    static uint8_t regs[64];
    if (n < 9 || n < 9u + f[6])
        return -1;
    memcpy(regs, f + 7, f[6]); // expect: tainted-length
    return 0;
}

int ok_takes_message_apart(const uint8_t *f, uint32_t n) {
    static uint8_t regs[64];
    if (n < 9 || n < 9u + f[6] || f[6] > sizeof(regs))
        return -1;
    memcpy(regs, f + 7, f[6]);
    return 0;
}
