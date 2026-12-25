/*
 * broker_link - MQTT side of the refrigeration controller
 *
 * ATSAME54P20A, bare metal with ASF4, BearSSL for everything cryptographic.
 * Functions return 0 or a negative BL_E_* code.
 */
#include "fw.h"

#define BL_E_SHORT   (-1)
#define BL_E_AUTH    (-2)
#define BL_E_RANGE   (-3)
#define BL_E_STATE   (-4)

#define SHADOW_SIZE  512
#define DELTA_MAX    256
#define SERIAL_WORDS 4

struct delta_msg {
	unsigned char iv[12];
	unsigned char tag[16];
	unsigned char body[DELTA_MAX];
};

struct cmd_msg {
	unsigned char seq[4];
	unsigned char op;
	unsigned char arg[3];
	unsigned char mac[32];
};

extern int  shadow_apply_json(const char *json, size_t len);
extern int  command_run(unsigned char op, const unsigned char arg[3]);
extern int  replay_accept(const unsigned char seq[4]);
extern void console_printf(const char *fmt, ...);
extern int  store_key(int slot, const unsigned char *key, size_t len);

static br_aes_ct_ctr_keys  s_ctr;
static br_gcm_context      s_gcm;
static br_hmac_key_context s_cmd_kc;
static unsigned char       s_shadow[SHADOW_SIZE];

void broker_keys_init(const unsigned char *delta_key, const unsigned char *cmd_key)
{
	br_aes_ct_ctr_init(&s_ctr, delta_key, 32);
	br_gcm_init(&s_gcm, &s_ctr.vtable, br_ghash_ctmul32);
	br_hmac_key_init(&s_cmd_kc, &br_sha256_vtable, cmd_key, 32);
}

static void clean(void *p, size_t len)
{
	volatile unsigned char *q = p;

	while (len--)
		*q++ = 0;
}

int bad_on_delta(struct delta_msg *m, size_t len, const char *topic)
{
	size_t n;

	if (len <= offsetof(struct delta_msg, body) || len > sizeof *m)
		return BL_E_SHORT;
	n = len - offsetof(struct delta_msg, body);

	br_gcm_reset(&s_gcm, m->iv, sizeof m->iv);
	br_gcm_aad_inject(&s_gcm, topic, strlen(topic));
	br_gcm_flip(&s_gcm);
	br_gcm_run(&s_gcm, 0, m->body, n); // expect: unauth-crypto
	return shadow_apply_json((const char *)m->body, n);
}

int ok_on_delta(struct delta_msg *m, size_t len, const char *topic)
{
	size_t n;

	if (len <= offsetof(struct delta_msg, body) || len > sizeof *m)
		return BL_E_SHORT;
	n = len - offsetof(struct delta_msg, body);

	br_gcm_reset(&s_gcm, m->iv, sizeof m->iv);
	br_gcm_aad_inject(&s_gcm, topic, strlen(topic));
	br_gcm_flip(&s_gcm);
	br_gcm_run(&s_gcm, 0, m->body, n);
	if (!br_gcm_check_tag(&s_gcm, m->tag)) {
		clean(m->body, n);
		return BL_E_AUTH;
	}
	return shadow_apply_json((const char *)m->body, n);
}

/* First boot: give the controller a storage key of its own. */
int bad_first_boot_key(int slot)
{
	static const uint32_t serial_addr[SERIAL_WORDS] = { 0x008061FC, 0x00806010, 0x00806014, 0x00806018 };
	br_hkdf_context hc;
	uint32_t serial[SERIAL_WORDS];
	unsigned char key[32];
	int i, r;

	for (i = 0; i < SERIAL_WORDS; i++)
		serial[i] = *(const volatile uint32_t *)(uintptr_t)serial_addr[i];

	br_hkdf_init(&hc, &br_sha256_vtable, "refrig-ctl", 10);
	br_hkdf_inject(&hc, serial, sizeof serial); // expect: weak-kdf
	br_hkdf_flip(&hc);
	br_hkdf_produce(&hc, "storage", 7, key, sizeof key);
	r = store_key(slot, key, sizeof key);
	clean(&hc, sizeof hc);
	clean(key, sizeof key);
	return r;
}

/* Binary shadow patch from the (already authenticated) session: off(2) len(1) data */
int bad_shadow_patch(const unsigned char *p, size_t plen)
{
	unsigned off, len;

	if (plen < 3)
		return BL_E_SHORT;
	off = (unsigned)p[0] << 8 | p[1];
	len = p[2];
	if (len > plen - 3 || len > SHADOW_SIZE)
		return BL_E_RANGE;
	memcpy(s_shadow + off, p + 3, len); // expect: tainted-length
	return 0;
}

int ok_shadow_patch(const unsigned char *p, size_t plen)
{
	unsigned off, len;

	if (plen < 3)
		return BL_E_SHORT;
	off = (unsigned)p[0] << 8 | p[1];
	len = p[2];
	if (len > plen - 3)
		return BL_E_RANGE;
	if (off >= SHADOW_SIZE || len > SHADOW_SIZE - off)
		return BL_E_RANGE;
	memcpy(s_shadow + off, p + 3, len);
	return 0;
}

static void command_mac(const struct cmd_msg *c, unsigned char out[32])
{
	br_hmac_context hc;

	br_hmac_init(&hc, &s_cmd_kc, 0);
	br_hmac_update(&hc, c, offsetof(struct cmd_msg, mac));
	br_hmac_out(&hc, out);
	clean(&hc, sizeof hc);
}

int bad_on_command(const struct cmd_msg *c)
{
	unsigned char mac[32];

	command_mac(c, mac);
	if (memcmp(mac, c->mac, sizeof mac) != 0) // expect: timing-compare
		return BL_E_AUTH;
	if (!replay_accept(c->seq))
		return BL_E_STATE;
	return command_run(c->op, c->arg);
}

int ok_on_command(const struct cmd_msg *c)
{
	uint32_t want[8], got[8], x = 0;
	int i;

	command_mac(c, (unsigned char *)want);
	memcpy(got, c->mac, sizeof got);
	for (i = 0; i < 8; i++)
		x |= want[i] ^ got[i];
	if (x != 0)
		return BL_E_AUTH;
	if (!replay_accept(c->seq))
		return BL_E_STATE;
	return command_run(c->op, c->arg);
}

/* Unsolicited lines from the LTE module, already split at CR LF. */
void bad_on_urc(const char *line)
{
	if (line[0] == '+' || strncmp(line, "NO CARRIER", 10) == 0) {
		console_printf("modem: ");
		console_printf(line); // expect: format-string
		console_printf("\r\n");
	}
}

void ok_on_urc(const char *line)
{
	if (line[0] == '+' || strncmp(line, "NO CARRIER", 10) == 0)
		console_printf("modem: %.64s\r\n", line);
}
