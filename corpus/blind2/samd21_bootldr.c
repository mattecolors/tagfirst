/*
 * bootldr.c - resident loader for the SAMD21G18A pump head
 *
 * 0x00000000  loader, 16 KB, locked by BOOTPROT
 * 0x00004000  application, 112 KB
 * 0x00020000  staging area, 112 KB, same on-chip flash
 *
 * TinyCrypt SHA-256 and micro-ecc.  No interrupts, no heap.
 */
#include "fw.h"

#define APP_BASE     0x00004000u
#define STAGE_BASE   0x00020000u
#define AREA_SIZE    0x0001C000u
#define ROW          256u
#define PROTO_BLKMAX 1024u
#define SOH          0x01
#define EOT          0x04
#define ACK          0x06
#define NAK          0x15

enum bl_rc { BL_OK, BL_TIMEOUT, BL_CRC, BL_BADHDR, BL_BADSIG, BL_OLD, BL_NVM };

struct manifest {
	uint32_t size;
	uint32_t version;
	uint32_t min_version;
	uint32_t crc;
	uint8_t  sig[64];
};

struct block {
	uint8_t  seq;
	uint16_t len;
	uint8_t  data[ROW];
};

extern int      uart_getc(uint32_t ms);
extern bool     uart_read(uint8_t *dst, uint32_t len, uint32_t ms);
extern void     uart_putc(uint8_t c);
extern bool     nvm_erase_row(uint32_t addr);
extern bool     nvm_write_row(uint32_t addr, const uint8_t row[ROW]);
extern uint32_t nvm_version_floor(void);
extern bool     nvm_set_version_floor(uint32_t v);
extern uint16_t crc16_ccitt(uint16_t crc, const uint8_t *p, uint32_t len);
extern uint32_t crc32_update(uint32_t crc, const uint8_t *p, uint32_t len);
extern bool     sflash_read(uint32_t addr, void *dst, uint32_t len);
extern void     app_jump(uint32_t base);
extern const uint8_t bl_pubkey[64];

static bool put_row(uint32_t addr, const uint8_t row[ROW])
{
	return nvm_erase_row(addr) && nvm_write_row(addr, row);
}

/* Manifest fields up to sig, then the image. */
static bool man_hash_start(struct tc_sha256_state_struct *st, const struct manifest *m)
{
	return tc_sha256_init(st) && tc_sha256_update(st, (const uint8_t *)m, offsetof(struct manifest, sig));
}

static bool man_sig_ok(struct tc_sha256_state_struct *st, const struct manifest *m)
{
	uint8_t dig[TC_SHA256_DIGEST_SIZE];

	return tc_sha256_final(dig, st) && uECC_verify(bl_pubkey, dig, sizeof dig, m->sig, uECC_secp256r1()) == 1;
}

static bool man_sane(const struct manifest *m)
{
	return m->size != 0 && m->size % ROW == 0 && m->size <= AREA_SIZE;
}

/* SOH seq len_hi len_lo data crc_hi crc_lo */
enum bl_rc bad_recv_block(struct block *b)
{
	uint8_t head[3], tail[2];

	if (uart_getc(3000) != SOH || !uart_read(head, sizeof head, 100))
		return BL_TIMEOUT;
	b->seq = head[0];
	b->len = (uint16_t)(head[1] << 8 | head[2]);
	if (b->len == 0 || b->len > PROTO_BLKMAX)
		return BL_BADHDR;
	if (!uart_read(b->data, b->len, 500) || !uart_read(tail, sizeof tail, 100)) // expect: tainted-length
		return BL_TIMEOUT;
	return crc16_ccitt(0, b->data, b->len) == (tail[0] << 8 | tail[1]) ? BL_OK : BL_CRC;
}

enum bl_rc ok_recv_block(struct block *b)
{
	uint8_t  head[3], tail[2];
	uint16_t wire, i;

	if (uart_getc(3000) != SOH || !uart_read(head, sizeof head, 100))
		return BL_TIMEOUT;
	b->seq = head[0];
	wire = (uint16_t)(head[1] << 8 | head[2]);
	b->len = wire < sizeof b->data ? wire : (uint16_t)sizeof b->data;
	if (!uart_read(b->data, b->len, 500))
		return BL_TIMEOUT;
	for (i = b->len; i < wire; i++)
		if (uart_getc(10) < 0)
			return BL_TIMEOUT;
	if (!uart_read(tail, sizeof tail, 100))
		return BL_TIMEOUT;
	if (b->len != wire || wire == 0)
		return BL_BADHDR;
	return crc16_ccitt(0, b->data, b->len) == (tail[0] << 8 | tail[1]) ? BL_OK : BL_CRC;
}

/* Blocks are always one full row, images are padded at build time. */
static enum bl_rc next_row(struct block *b, uint8_t seq)
{
	enum bl_rc rc;
	int tries;

	for (tries = 0; tries < 8; tries++) {
		rc = ok_recv_block(b);
		if (rc == BL_OK && b->len == ROW && b->seq == seq)
			return BL_OK;
		uart_putc(NAK);
	}
	return BL_TIMEOUT;
}

enum bl_rc bad_serial_session(const struct manifest *m)
{
	static struct block b;
	uint32_t at, crc = 0;
	uint8_t  seq = 1;

	if (!man_sane(m))
		return BL_BADHDR;
	if (m->version <= nvm_version_floor())
		return BL_OLD;
	for (at = 0; at < m->size; at += ROW, seq++) {
		if (next_row(&b, seq) != BL_OK)
			return BL_TIMEOUT;
		if (!put_row(APP_BASE + at, b.data)) // expect: unverified-image
			return BL_NVM;
		crc = crc32_update(crc, b.data, ROW);
		uart_putc(ACK);
	}
	if (crc != m->crc)
		return BL_CRC;
	if (!nvm_set_version_floor(m->version))
		return BL_NVM;
	app_jump(APP_BASE);
	return BL_OK;
}

static enum bl_rc stage_verify(const struct manifest *m)
{
	struct tc_sha256_state_struct st;

	if (!man_hash_start(&st, m) || !tc_sha256_update(&st, (const uint8_t *)STAGE_BASE, m->size) || !man_sig_ok(&st, m))
		return BL_BADSIG;
	return BL_OK;
}

static enum bl_rc stage_to_app(uint32_t size)
{
	uint8_t  row[ROW];
	uint32_t at;

	for (at = 0; at < size; at += ROW) {
		memcpy(row, (const void *)(uintptr_t)(STAGE_BASE + at), ROW);
		if (!put_row(APP_BASE + at, row))
			return BL_NVM;
	}
	return BL_OK;
}

enum bl_rc ok_serial_session(const struct manifest *m)
{
	static struct block b;
	uint32_t   at;
	uint8_t    seq = 1;
	enum bl_rc rc;

	if (!man_sane(m))
		return BL_BADHDR;
	if (m->version <= nvm_version_floor())
		return BL_OLD;
	for (at = 0; at < m->size; at += ROW, seq++) {
		if (next_row(&b, seq) != BL_OK)
			return BL_TIMEOUT;
		if (!put_row(STAGE_BASE + at, b.data))
			return BL_NVM;
		uart_putc(ACK);
	}
	rc = stage_verify(m);
	if (rc == BL_OK)
		rc = stage_to_app(m->size);
	if (rc != BL_OK)
		return rc;
	if (!nvm_set_version_floor(m->version))
		return BL_NVM;
	app_jump(APP_BASE);
	return BL_OK;
}

/* Field update cartridge: SPI flash, manifest at 0, image at 0x1000. */
enum bl_rc bad_cartridge_load(void)
{
	struct tc_sha256_state_struct st;
	struct manifest m;
	uint8_t  row[ROW];
	uint32_t at;

	if (!sflash_read(0, &m, sizeof m) || !man_sane(&m))
		return BL_BADHDR;
	if (m.version <= nvm_version_floor())
		return BL_OLD;
	if (!man_hash_start(&st, &m))
		return BL_BADSIG;
	for (at = 0; at < m.size; at += ROW) {
		if (!sflash_read(0x1000 + at, row, ROW))
			return BL_TIMEOUT;
		if (!tc_sha256_update(&st, row, ROW))
			return BL_BADSIG;
		if (!put_row(APP_BASE + at, row)) // expect: verify-after-use
			return BL_NVM;
	}
	if (!man_sig_ok(&st, &m))
		return BL_BADSIG;
	return nvm_set_version_floor(m.version) ? BL_OK : BL_NVM;
}

/* The application put manifest and image into place and asked for a reset. */
enum bl_rc bad_staged_install(const struct manifest *m)
{
	enum bl_rc rc;

	if (!man_sane(m))
		return BL_BADHDR;
	rc = stage_verify(m);
	if (rc != BL_OK)
		return rc;
	if (m->version < m->min_version)
		return BL_OLD;
	return stage_to_app(m->size); // expect: rollback
}

enum bl_rc ok_staged_install(const struct manifest *m)
{
	enum bl_rc rc;

	if (!man_sane(m))
		return BL_BADHDR;
	rc = stage_verify(m);
	if (rc != BL_OK)
		return rc;
	if (m->version < nvm_version_floor())
		return BL_OLD;
	rc = stage_to_app(m->size);
	if (rc == BL_OK && !nvm_set_version_floor(m->version))
		rc = BL_NVM;
	return rc;
}
