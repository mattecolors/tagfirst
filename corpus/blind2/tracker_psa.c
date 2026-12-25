/*
 * Copyright (c) Pallet tracker firmware team
 *
 * nRF9160 DK / custom board, nRF Connect SDK, PSA Crypto through TF-M.
 */
#include "fw.h"

#define PSA_TRY(expr)                                   \
	do {                                            \
		status = (expr);                        \
		if (status != PSA_SUCCESS) {            \
			goto out;                       \
		}                                       \
	} while (0)

#define NONCE_LEN     12
#define TAG_LEN       16
#define SLOT1_ID      3
#define IMG_MAGIC     0x96f3b83du
#define FENCE_MAX     8
#define APP_VERSION   0x00020500u

struct pos_header {
	uint32_t device;
	uint32_t uptime_s;
	uint16_t battery_mv;
	uint16_t flags;
} PACKED;

struct pos_fix {
	int32_t lat_e7, lon_e7;
	uint16_t hdop;
	uint8_t sats;
	uint8_t mode;
} PACKED;

struct pos_msg {
	uint8_t nonce[NONCE_LEN];
	uint8_t head[sizeof(struct pos_header) + TAG_LEN];
	uint8_t fix[sizeof(struct pos_fix) + TAG_LEN];
} PACKED;

struct img_header {
	uint32_t magic;
	uint32_t version;
	uint32_t img_size;
	uint32_t reserved;
} PACKED;

struct fence {
	int32_t lat_e7, lon_e7;
	uint32_t radius_m;
} PACKED;

struct channel_keys {
	psa_key_id_t enc;
	psa_key_id_t mac;
};

extern psa_key_id_t pos_key, fence_key, release_key, root_key;
extern int cloud_send(const void *data, size_t len);
extern int fences_apply(const struct fence *f, size_t count);
extern int counter_read(uint32_t *value);
extern int counter_raise(uint32_t value);

int bad_publish_position(const struct pos_header *hdr, const struct pos_fix *fix)
{
	struct pos_msg msg;
	psa_status_t status;
	size_t n;

	PSA_TRY(psa_generate_random(msg.nonce, sizeof(msg.nonce)));
	PSA_TRY(psa_aead_encrypt(pos_key, PSA_ALG_GCM, msg.nonce, NONCE_LEN, NULL, 0, (const uint8_t *)hdr,
				 sizeof(*hdr), msg.head, sizeof(msg.head), &n));
	PSA_TRY(psa_aead_encrypt(pos_key, PSA_ALG_GCM, msg.nonce, NONCE_LEN, msg.head, sizeof(msg.head), // expect: nonce-reuse
				 (const uint8_t *)fix, sizeof(*fix), msg.fix, sizeof(msg.fix), &n));
	return cloud_send(&msg, sizeof(msg));
out:
	LOG_ERR("publish: %d\n", (int)status);
	return -EIO;
}

int ok_publish_position(const struct pos_header *hdr, const struct pos_fix *fix)
{
	struct pos_msg msg;
	uint8_t nonce[NONCE_LEN];
	psa_status_t status;
	size_t n;

	PSA_TRY(psa_generate_random(msg.nonce, sizeof(msg.nonce)));
	memcpy(nonce, msg.nonce, sizeof(nonce));
	PSA_TRY(psa_aead_encrypt(pos_key, PSA_ALG_GCM, nonce, NONCE_LEN, NULL, 0, (const uint8_t *)hdr,
				 sizeof(*hdr), msg.head, sizeof(msg.head), &n));
	/* second record: last bit flipped, the receiver does the same */
	nonce[NONCE_LEN - 1] ^= 0x01;
	PSA_TRY(psa_aead_encrypt(pos_key, PSA_ALG_GCM, nonce, NONCE_LEN, msg.head, sizeof(msg.head),
				 (const uint8_t *)fix, sizeof(*fix), msg.fix, sizeof(msg.fix), &n));
	return cloud_send(&msg, sizeof(msg));
out:
	LOG_ERR("publish: %d\n", (int)status);
	return -EIO;
}

/* One time secret shown as a QR code on the e-paper label for claiming the device. */
void bad_new_claim_secret(uint8_t secret[20])
{
	(void)psa_generate_random(secret, 20); // expect: rng-ignored
}

int ok_new_claim_secret(uint8_t secret[20])
{
	psa_status_t status;

	PSA_TRY(psa_generate_random(secret, 20));
	return 0;
out:
	mbedtls_platform_zeroize(secret, 20);
	LOG_ERR("claim secret: %d\n", (int)status);
	return -EIO;
}

/* seq(4) | count(1) | rsv(3) | struct fence[count] | hmac(32) */
static psa_status_t fence_decode(const uint8_t *msg, size_t body, struct fence *out, size_t *count)
{
	size_t n = msg[4];

	if (n > FENCE_MAX || body != 8 + n * sizeof(struct fence)) {
		return -135;
	}
	memcpy(out, msg + 8, n * sizeof(struct fence));
	*count = n;
	return PSA_SUCCESS;
}

int bad_handle_fences(const uint8_t *msg, size_t len)
{
	struct fence f[FENCE_MAX];
	psa_status_t status;
	size_t count = 0, body;

	if (len < 8 + 32) {
		return -EMSGSIZE;
	}
	body = len - 32;
	status = psa_mac_verify(fence_key, PSA_ALG_HMAC(PSA_ALG_SHA_256), msg, body, msg + body, 32); // expect: verify-ignored
	status = fence_decode(msg, body, f, &count);
	if (status != PSA_SUCCESS) {
		LOG_WRN("fences: %d\n", (int)status);
		return -EINVAL;
	}
	return fences_apply(f, count);
}

int ok_handle_fences(const uint8_t *msg, size_t len)
{
	struct fence f[FENCE_MAX];
	psa_status_t status;
	size_t count = 0, body;

	if (len < 8 + 32) {
		return -EMSGSIZE;
	}
	body = len - 32;
	status = psa_mac_verify(fence_key, PSA_ALG_HMAC(PSA_ALG_SHA_256), msg, body, msg + body, 32);
	if (status == PSA_SUCCESS) {
		status = fence_decode(msg, body, f, &count);
	}
	if (status != PSA_SUCCESS) {
		LOG_WRN("fences: %d\n", (int)status);
		return -EINVAL;
	}
	return fences_apply(f, count);
}

/* Slot 1 is on-chip flash.  Header, body and a raw P-256 signature follow each other. */
static psa_status_t slot_check(const struct flash_area *fa, struct img_header *hdr)
{
	psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
	uint8_t buf[256], digest[32], sig[64];
	psa_status_t status;
	uint32_t off, end;
	size_t n;

	if (flash_area_read(fa, 0, hdr, sizeof(*hdr)) || hdr->magic != IMG_MAGIC ||
	    hdr->img_size > fa->fa_size - sizeof(*hdr) - sizeof(sig)) {
		return -135;
	}
	end = sizeof(*hdr) + hdr->img_size;

	PSA_TRY(psa_hash_setup(&op, PSA_ALG_SHA_256));
	for (off = 0; off < end; off += n) {
		n = (end - off < sizeof(buf)) ? end - off : sizeof(buf);
		if (flash_area_read(fa, off, buf, n)) {
			status = -146;
			goto out;
		}
		PSA_TRY(psa_hash_update(&op, buf, n));
	}
	PSA_TRY(psa_hash_finish(&op, digest, sizeof(digest), &n));
	if (flash_area_read(fa, end, sig, sizeof(sig))) {
		status = -146;
		goto out;
	}
	status = psa_verify_hash(release_key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), digest, sizeof(digest), sig, sizeof(sig));
out:
	(void)psa_hash_abort(&op);
	return status;
}

int bad_fota_done(void)
{
	const struct flash_area *fa;
	struct img_header hdr;
	psa_status_t status;

	if (flash_area_open(SLOT1_ID, &fa)) {
		return -EIO;
	}
	status = slot_check(fa, &hdr);
	flash_area_close(fa);
	if (status != PSA_SUCCESS) {
		LOG_ERR("fota: image rejected, %d\n", (int)status);
		return -EACCES;
	}
	if (hdr.version == APP_VERSION) {
		LOG_INF("fota: nothing to do\n");
		return 0;
	}
	return boot_request_upgrade(BOOT_UPGRADE_TEST); // expect: rollback
}

int ok_fota_done(void)
{
	const struct flash_area *fa;
	struct img_header hdr;
	psa_status_t status;
	uint32_t floor;

	if (flash_area_open(SLOT1_ID, &fa)) {
		return -EIO;
	}
	status = slot_check(fa, &hdr);
	flash_area_close(fa);
	if (status != PSA_SUCCESS) {
		LOG_ERR("fota: image rejected, %d\n", (int)status);
		return -EACCES;
	}
	if (counter_read(&floor)) {
		return -EIO;
	}
	if (hdr.version <= APP_VERSION || hdr.version < floor) {
		LOG_INF("fota: %08x not newer\n", (unsigned)hdr.version);
		return -EINVAL;
	}
	if (counter_raise(hdr.version)) {
		return -EIO;
	}
	return boot_request_upgrade(BOOT_UPGRADE_TEST);
}

int bad_open_channel(const uint8_t salt[32], struct channel_keys *keys)
{
	psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	uint8_t okm[64]; // expect: secret-not-wiped
	psa_status_t status;

	PSA_TRY(psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256)));
	PSA_TRY(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_SALT, salt, 32));
	PSA_TRY(psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET, root_key));
	PSA_TRY(psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_INFO, (const uint8_t *)"chan", 4));
	PSA_TRY(psa_key_derivation_output_bytes(&op, okm, sizeof(okm)));

	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, 256);
	psa_set_key_algorithm(&attr, PSA_ALG_GCM);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
	PSA_TRY(psa_import_key(&attr, okm, 32, &keys->enc));

	psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
	psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
	status = psa_import_key(&attr, okm + 32, 32, &keys->mac);
	if (status != PSA_SUCCESS) {
		(void)psa_destroy_key(keys->enc);
	}
out:
	(void)psa_key_derivation_abort(&op);
	return status == PSA_SUCCESS ? 0 : -EIO;
}
