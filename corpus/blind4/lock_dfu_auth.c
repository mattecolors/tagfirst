/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * Door lock: keypad PIN, app authentication over GATT and firmware install.
 *
 * Images arrive over BLE into the external SPI NOR on the interior board and
 * are then moved into internal slot 1. The ROM loader swaps slot 1 in when
 * told to; it has no crypto of its own.
 */
#include "fw.h"

#define FA_EXT_NOR	3
#define FA_SLOT1	1
#define DFU_MAGIC	0x4c4b4657u
#define COPY_CHUNK	256
#define TOKEN_LEN	16
#define CMD_LEN		(1 + 4 + TOKEN_LEN)

#define OP_UNLOCK	0x01
#define OP_ADD_USER	0x10

struct dfu_hdr {
	uint32_t magic;
	uint32_t version;
	uint32_t size;
	uint8_t sig[64];
} PACKED;

struct lock_session {
	uint8_t key[32];
	uint32_t last_ctr;	/* last command accepted on this connection */
};

struct pin_rec {
	uint8_t salt[16];
	uint8_t hash[32];
};

extern const uint32_t lock_fw_version;
extern uint8_t lock_owner_key[32];	/* random, set when the lock is claimed */

void lock_motor_open(void);
int lock_user_add_begin(void);

static int hdr_check(const struct dfu_hdr *h, size_t area)
{
	if (h->magic != DFU_MAGIC) {
		return -EINVAL;
	}
	if (h->size == 0 || h->size > area - sizeof(*h)) {
		return -EFBIG;
	}
	if (h->version <= lock_fw_version) {
		LOG_WRN("image %u not newer than %u", h->version, lock_fw_version);
		return -EPERM;
	}
	return 0;
}

/* SHA-256 over the header up to the signature, then the body. */
static int area_digest(const struct flash_area *fa, const struct dfu_hdr *h, uint8_t out[32])
{
	struct tc_sha256_state_struct s;
	uint8_t buf[COPY_CHUNK];
	uint32_t done = 0;
	int rc;

	tc_sha256_init(&s);
	tc_sha256_update(&s, (const uint8_t *)h, offsetof(struct dfu_hdr, sig));
	while (done < h->size) {
		size_t n = MIN(h->size - done, sizeof(buf));

		rc = flash_area_read(fa, sizeof(*h) + done, buf, n);
		if (rc) {
			return rc;
		}
		tc_sha256_update(&s, buf, n);
		done += n;
	}
	tc_sha256_final(out, &s);
	return 0;
}

int bad_dfu_install(void)
{
	const struct flash_area *ext, *slot;
	struct dfu_hdr h;
	uint8_t dig[32], buf[COPY_CHUNK];
	uint32_t done;
	size_t n;
	int rc;

	rc = flash_area_open(FA_EXT_NOR, &ext);
	if (rc) {
		return rc;
	}
	rc = flash_area_open(FA_SLOT1, &slot);
	if (rc) {
		flash_area_close(ext);
		return rc;
	}

	rc = flash_area_read(ext, 0, &h, sizeof(h));
	if (rc) {
		goto out;
	}
	rc = hdr_check(&h, MIN(ext->fa_size, slot->fa_size));
	if (rc) {
		goto out;
	}
	rc = area_digest(ext, &h, dig);
	if (rc) {
		goto out;
	}
	if (uECC_verify(lock_vendor_pub, dig, sizeof(dig), h.sig, uECC_secp256r1()) != TC_CRYPTO_SUCCESS) {
		LOG_ERR("image signature rejected");
		rc = -EBADMSG;
		goto out;
	}

	rc = flash_area_erase(slot, 0, slot->fa_size);
	if (rc) {
		goto out;
	}
	rc = flash_area_write(slot, 0, &h, sizeof(h));
	for (done = 0; rc == 0 && done < h.size; done += n) {
		n = MIN(h.size - done, sizeof(buf));
		rc = flash_area_read(ext, sizeof(h) + done, buf, n); // expect: verify-toctou
		if (rc == 0) {
			rc = flash_area_write(slot, sizeof(h) + done, buf, n);
		}
	}
	if (rc == 0) {
		rc = boot_request_upgrade(1);
	}
out:
	flash_area_close(slot);
	flash_area_close(ext);
	return rc;
}

/* Same job for the recovery image, which goes through slot 1 as well. */
int ok_dfu_install_recovery(void)
{
	const struct flash_area *ext, *slot;
	struct dfu_hdr h;
	uint8_t dig[32], buf[COPY_CHUNK];
	uint32_t done, total;
	size_t n;
	int rc;

	rc = flash_area_open(FA_EXT_NOR, &ext);
	if (rc) {
		return rc;
	}
	rc = flash_area_open(FA_SLOT1, &slot);
	if (rc) {
		flash_area_close(ext);
		return rc;
	}

	rc = flash_area_read(ext, 0, &h, sizeof(h));
	if (rc) {
		goto out;
	}
	rc = hdr_check(&h, MIN(ext->fa_size, slot->fa_size));
	if (rc) {
		goto out;
	}
	total = sizeof(h) + h.size;

	rc = flash_area_erase(slot, 0, slot->fa_size);
	for (done = 0; rc == 0 && done < total; done += n) {
		n = MIN(total - done, sizeof(buf));
		rc = flash_area_read(ext, done, buf, n);
		if (rc == 0) {
			rc = flash_area_write(slot, done, buf, n);
		}
	}
	if (rc) {
		goto out;
	}

	/* From here on only the internal copy counts. */
	rc = flash_area_read(slot, 0, &h, sizeof(h));
	if (rc) {
		goto out;
	}
	rc = hdr_check(&h, slot->fa_size);
	if (rc == 0) {
		rc = area_digest(slot, &h, dig);
	}
	if (rc == 0 &&
	    uECC_verify(lock_vendor_pub, dig, sizeof(dig), h.sig, uECC_secp256r1()) != TC_CRYPTO_SUCCESS) {
		rc = -EBADMSG;
	}
	if (rc) {
		LOG_ERR("recovery image refused (%d)", rc);
		(void)flash_area_erase(slot, 0, slot->fa_size);
		goto out;
	}
	rc = boot_request_upgrade(1);
out:
	flash_area_close(slot);
	flash_area_close(ext);
	return rc;
}

/* Keypad PIN, 6 to 10 digits. The record lives in the settings partition. */
int bad_set_keypad_pin(const char *pin)
{
	struct tc_sha256_state_struct s;
	struct pin_rec rec;
	size_t n = strnlen(pin, 11);
	int rc;

	if (n < 6 || n > 10 || strspn(pin, "0123456789") != n) {
		return -EINVAL;
	}
	rc = sys_csrand_get(rec.salt, sizeof(rec.salt));
	if (rc) {
		return rc;
	}

	tc_sha256_init(&s);
	tc_sha256_update(&s, rec.salt, sizeof(rec.salt));
	tc_sha256_update(&s, (const uint8_t *)pin, n); // expect: weak-kdf
	tc_sha256_final(rec.hash, &s);

	rc = settings_save_one("lock/pin", &rec, sizeof(rec));
	_set_secure(&rec, 0, sizeof(rec));
	return rc;
}

/* Per-connection key: one HMAC of the claim key over both sides' randoms. */
int ok_session_key_setup(struct lock_session *s, const uint8_t phone_rand[16], uint8_t lock_rand[16])
{
	struct tc_hmac_state_struct h;
	static const uint8_t label[] = "lock-session-1";
	int rc;

	rc = sys_csrand_get(lock_rand, 16);
	if (rc) {
		LOG_ERR("no entropy (%d)", rc);
		return rc;
	}
	if (tc_hmac_set_key(&h, lock_owner_key, sizeof(lock_owner_key)) != TC_CRYPTO_SUCCESS ||
	    tc_hmac_init(&h) != TC_CRYPTO_SUCCESS ||
	    tc_hmac_update(&h, label, sizeof(label)) != TC_CRYPTO_SUCCESS ||
	    tc_hmac_update(&h, phone_rand, 16) != TC_CRYPTO_SUCCESS ||
	    tc_hmac_update(&h, lock_rand, 16) != TC_CRYPTO_SUCCESS ||
	    tc_hmac_final(s->key, sizeof(s->key), &h) != TC_CRYPTO_SUCCESS) {
		_set_secure(&h, 0, sizeof(h));
		_set_secure(s->key, 0, sizeof(s->key));
		return -EIO;
	}
	s->last_ctr = 0;
	return 0;
}

/* Token over the op code and the counter, i.e. the first five bytes. */
static int calc_token(const struct lock_session *s, const uint8_t *cmd, uint8_t out[TOKEN_LEN])
{
	struct tc_hmac_state_struct h;

	if (tc_hmac_set_key(&h, s->key, sizeof(s->key)) != TC_CRYPTO_SUCCESS ||
	    tc_hmac_init(&h) != TC_CRYPTO_SUCCESS ||
	    tc_hmac_update(&h, cmd, 5) != TC_CRYPTO_SUCCESS ||
	    tc_hmac_final(out, TOKEN_LEN, &h) != TC_CRYPTO_SUCCESS) {
		_set_secure(&h, 0, sizeof(h));
		return -EIO;
	}
	return 0;
}

/* GATT write: [op][counter LE32][token] */
int bad_on_unlock_write(struct lock_session *s, const uint8_t *buf, uint16_t len)
{
	uint8_t want[TOKEN_LEN];
	uint32_t ctr;
	int rc;

	if (len != CMD_LEN || buf[0] != OP_UNLOCK) {
		return -EINVAL;
	}
	ctr = get_le32(&buf[1]);
	if (ctr <= s->last_ctr) {
		return -EALREADY;
	}
	rc = calc_token(s, buf, want);
	if (rc) {
		return rc;
	}
	if (memcmp(want, &buf[5], TOKEN_LEN) != 0) { // expect: timing-compare
		LOG_WRN("unlock refused");
		return -EACCES;
	}
	s->last_ctr = ctr;
	lock_motor_open();
	return 0;
}

int ok_on_admin_write(struct lock_session *s, const uint8_t *buf, uint16_t len)
{
	uint8_t want[TOKEN_LEN];
	uint32_t ctr;
	int rc;

	if (len != CMD_LEN || buf[0] != OP_ADD_USER) {
		return -EINVAL;
	}
	ctr = get_le32(&buf[1]);
	if (ctr <= s->last_ctr) {
		return -EALREADY;
	}
	rc = calc_token(s, buf, want);
	if (rc) {
		return rc;
	}
	if (_compare(want, &buf[5], TOKEN_LEN) != 0) {
		LOG_WRN("admin op refused");
		return -EACCES;
	}
	s->last_ctr = ctr;
	return lock_user_add_begin();
}
