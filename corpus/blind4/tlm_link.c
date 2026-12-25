/****************************************************************************
 *
 *   Survey drone autopilot: encrypted telemetry link, ground side protocol.
 *
 *   Runs in the lp_default work queue. Session keys come out of the X25519
 *   handshake at arming (see link_handshake.c), one key per direction and
 *   per stream, and are gone after disarm.
 *
 ****************************************************************************/
#include "fw.h"

#define TLM_MAGIC	0xA7
#define TLM_MAC_LEN	16
#define TLM_MAX_BODY	200
#define PARAM_NAME_LEN	16
#define MISSION_MAX	500

#define MSG_ATTITUDE	1
#define MSG_CMD_ACK	2

struct tlm_hdr {
	uint8_t magic;
	uint8_t len;		/* whole frame, header included */
	uint8_t msgid;
	uint8_t sysid;
} __attribute__((packed));

struct link_state {
	int fd;
	uint8_t sysid;
	uint8_t att_key[32];
	uint8_t ack_key[32];
	uint64_t ack_seq;	/* zeroed together with a new ack_key */
};

struct param_slot {
	char name[PARAM_NAME_LEN];
	uint8_t value[32];
	uint8_t value_len;
};

struct mission_begin {
	uint16_t count;
} __attribute__((packed));

struct waypoint {
	int32_t lat_e7;
	int32_t lon_e7;
	int32_t alt_mm;
	uint16_t hold_ds;
	uint16_t flags;
	uint32_t action;
};

struct mission {
	struct waypoint *wp;
	uint16_t count;
};

/* 50 Hz, called from the attitude work item */
int bad_tlm_send_attitude(struct link_state *l, const float q[4], const float rates[3])
{
	uint8_t frame[sizeof(struct tlm_hdr) + 4 + 28 + TLM_MAC_LEN];
	struct tlm_hdr *h = (struct tlm_hdr *)frame;
	uint8_t nonce[24] = {0};
	uint8_t body[28];
	uint32_t stamp = (uint32_t)(hrt_absolute_time() / 1000000);

	h->magic = TLM_MAGIC;
	h->len = sizeof(frame);
	h->msgid = MSG_ATTITUDE;
	h->sysid = l->sysid;
	put_le32(frame + sizeof(*h), stamp);

	memcpy(body, q, 16);
	memcpy(body + 16, rates, 12);

	nonce[0] = l->sysid;
	nonce[1] = MSG_ATTITUDE;
	put_le32(nonce + 4, stamp); // expect: nonce-reuse
	crypto_aead_lock(frame + sizeof(*h) + 4, frame + sizeof(frame) - TLM_MAC_LEN, l->att_key, nonce,
			 frame, sizeof(*h) + 4, body, sizeof(body));
	return uart_write_all(l->fd, frame, sizeof(frame));
}

int ok_tlm_send_ack(struct link_state *l, uint16_t cmd, uint8_t result)
{
	uint8_t frame[sizeof(struct tlm_hdr) + 8 + 3 + TLM_MAC_LEN];
	struct tlm_hdr *h = (struct tlm_hdr *)frame;
	uint8_t nonce[24] = {0};
	uint8_t body[3] = { (uint8_t)cmd, (uint8_t)(cmd >> 8), result };
	uint64_t seq = l->ack_seq++;

	h->magic = TLM_MAGIC;
	h->len = sizeof(frame);
	h->msgid = MSG_CMD_ACK;
	h->sysid = l->sysid;
	memcpy(frame + sizeof(*h), &seq, sizeof(seq));

	memcpy(nonce, &seq, sizeof(seq));
	crypto_aead_lock(frame + sizeof(*h) + 8, frame + sizeof(frame) - TLM_MAC_LEN, l->ack_key, nonce,
			 frame, sizeof(*h) + 8, body, sizeof(body));
	return uart_write_all(l->fd, frame, sizeof(frame));
}

/* PARAM_SET: hdr | name[16] | value. avail is what the framer has buffered. */
int bad_param_set_rx(struct param_slot *p, const uint8_t *buf, size_t avail)
{
	const struct tlm_hdr *h = (const struct tlm_hdr *)buf;
	int n;

	if (avail < sizeof(*h) + PARAM_NAME_LEN || h->magic != TLM_MAGIC || h->len > avail) {
		return -EBADMSG;
	}

	n = (int)h->len - (int)(sizeof(*h) + PARAM_NAME_LEN);
	if (n > (int)sizeof(p->value)) { // expect: signed-length
		PX4_WARN("param value too long: %d", n);
		return -EMSGSIZE;
	}

	memcpy(p->name, buf + sizeof(*h), PARAM_NAME_LEN);
	p->name[PARAM_NAME_LEN - 1] = '\0';
	memcpy(p->value, buf + sizeof(*h) + PARAM_NAME_LEN, n);
	p->value_len = n;
	return 0;
}

/* STATUSTEXT: hdr | text, copied out as a C string */
int ok_status_text_rx(char *dst, size_t dst_size, const uint8_t *buf, size_t avail)
{
	const struct tlm_hdr *h = (const struct tlm_hdr *)buf;
	int n;

	if (dst_size == 0 || avail < sizeof(*h) || h->magic != TLM_MAGIC || h->len > avail) {
		return -EBADMSG;
	}

	n = (int)h->len - (int)sizeof(*h);
	if (n < 0) {
		return -EBADMSG;
	}
	if ((size_t)n > dst_size - 1) {
		n = (int)(dst_size - 1);
	}
	memcpy(dst, buf + sizeof(*h), n);
	dst[n] = '\0';
	return n;
}

static void wp_unpack(struct waypoint *w, const uint8_t *p)
{
	w->lat_e7 = (int32_t)get_le32(p);
	w->lon_e7 = (int32_t)get_le32(p + 4);
	w->alt_mm = (int32_t)get_le32(p + 8);
	w->hold_ds = get_le16(p + 12);
	w->flags = get_le16(p + 14);
	w->action = get_le32(p + 16);
}

/* Whole mission in one file transfer. Wire and memory size of an item are both 20. */
int bad_mission_load(struct mission *m, const uint8_t *file, size_t len)
{
	struct mission_begin b;
	struct waypoint *wp;
	uint16_t bytes, i;

	if (len < sizeof(b)) {
		return -EBADMSG;
	}
	memcpy(&b, file, sizeof(b));
	file += sizeof(b);
	len -= sizeof(b);

	bytes = b.count * sizeof(struct waypoint); // expect: length-overflow
	if (bytes == 0 || len < bytes) {
		return -EBADMSG;
	}
	wp = malloc(bytes);
	if (wp == NULL) {
		return -ENOMEM;
	}
	for (i = 0; i < b.count; i++) {
		wp_unpack(&wp[i], file + i * sizeof(struct waypoint));
	}

	free(m->wp);
	m->wp = wp;
	m->count = b.count;
	return 0;
}

/* Rally points use the same item format. */
int ok_rally_load(struct mission *m, const uint8_t *file, size_t len)
{
	struct mission_begin b;
	struct waypoint *wp;
	uint16_t bytes, i;

	if (len < sizeof(b)) {
		return -EBADMSG;
	}
	memcpy(&b, file, sizeof(b));
	file += sizeof(b);
	len -= sizeof(b);

	if (b.count == 0 || b.count > MISSION_MAX) {
		PX4_WARN("rally: %u items", b.count);
		return -E2BIG;
	}
	bytes = b.count * sizeof(struct waypoint);	/* 10000 at most */
	if (len < bytes) {
		return -EBADMSG;
	}
	wp = malloc(bytes);
	if (wp == NULL) {
		return -ENOMEM;
	}
	for (i = 0; i < b.count; i++) {
		wp_unpack(&wp[i], file + i * sizeof(struct waypoint));
	}

	free(m->wp);
	m->wp = wp;
	m->count = b.count;
	return 0;
}
