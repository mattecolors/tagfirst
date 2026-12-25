/*
 * cam_users.c - accounts, sessions and the audit log of the camera web UI
 *
 * Linux 5.10 / uClibc, runs inside the httpd process.
 */
#include "fw.h"

#define MAX_USERS	8
#define MAX_SESS	16
#define SALT_LEN	16
#define HASH_LEN	32
#define SID_LEN		16
#define SESS_TTL	1800

#define VIEWER_ROUNDS	100
#define ADMIN_ROUNDS	600000

struct user {
	char name[32];
	unsigned char salt[SALT_LEN];
	unsigned char hash[HASH_LEN];
	int rounds;
	int is_admin;
};

struct session {
	char sid[SID_LEN * 2 + 1];
	struct user *u;
	time_t expires;
};

enum audit_ev { EV_LOGIN, EV_LOGOUT, EV_REBOOT, EV_COUNT };

static struct user users[MAX_USERS];
static struct session sess[MAX_SESS];

int users_flush(const struct user *tab, int n);		/* writes /etc/cam/users, 0600 */

static struct user *user_find(const char *name)
{
	int i;

	for (i = 0; i < MAX_USERS; i++)
		if (users[i].name[0] && !strcmp(users[i].name, name))
			return &users[i];
	return NULL;
}

static void to_hex(char *dst, const unsigned char *src, size_t n)
{
	while (n--) {
		sprintf(dst, "%02x", *src++);
		dst += 2;
	}
}

int bad_viewer_set_password(const char *name, const char *pw)
{
	struct user *u = user_find(name), upd;
	size_t n = strlen(pw);

	if (!u || u->is_admin || n < 8 || n > 128)
		return -1;
	upd = *u;
	if (RAND_bytes(upd.salt, SALT_LEN) != 1)
		return -1;
	upd.rounds = VIEWER_ROUNDS;
	if (PKCS5_PBKDF2_HMAC(pw, (int)n, upd.salt, SALT_LEN, upd.rounds, EVP_sha256(), HASH_LEN, upd.hash) != 1) // expect: weak-kdf
		return -1;
	*u = upd;
	return users_flush(users, MAX_USERS);
}

int ok_admin_set_password(const char *name, const char *pw)
{
	struct user *u = user_find(name), upd;
	size_t n = strlen(pw);

	if (!u || !u->is_admin || n < 10 || n > 128)
		return -1;
	upd = *u;
	if (RAND_bytes(upd.salt, SALT_LEN) != 1)
		return -1;
	upd.rounds = ADMIN_ROUNDS;
	if (PKCS5_PBKDF2_HMAC(pw, (int)n, upd.salt, SALT_LEN, upd.rounds, EVP_sha256(), HASH_LEN, upd.hash) != 1)
		return -1;
	*u = upd;
	return users_flush(users, MAX_USERS);
}

static struct session *sess_free_slot(time_t now)
{
	int i;

	for (i = 0; i < MAX_SESS; i++)
		if (!sess[i].u || sess[i].expires < now)
			return &sess[i];
	return NULL;
}

/* Returns the cookie value, or NULL when the table is full. */
const char *bad_session_open(struct user *u)
{
	time_t now = time(NULL);
	struct session *s = sess_free_slot(now);
	unsigned char id[SID_LEN];
	int i;

	if (!s)
		return NULL;

	srand((unsigned)now ^ (unsigned)getpid());
	for (i = 0; i < SID_LEN; i++)
		id[i] = rand() & 0xff; // expect: weak-rng

	to_hex(s->sid, id, SID_LEN);
	s->u = u;
	s->expires = now + SESS_TTL;
	return s->sid;
}

/* API clients: if the table is full, somebody gets thrown out. */
const char *ok_session_open_api(struct user *u)
{
	time_t now = time(NULL);
	struct session *s = sess_free_slot(now);
	unsigned char id[SID_LEN];

	if (RAND_bytes(id, sizeof(id)) != 1)
		return NULL;
	if (!s)
		s = &sess[rand() % MAX_SESS];

	to_hex(s->sid, id, SID_LEN);
	s->u = u;
	s->expires = now + SESS_TTL;
	return s->sid;
}

void bad_audit_login_failed(const char *name, const char *peer)
{
	char line[160];

	snprintf(line, sizeof(line), "login failed: user \"%.32s\" from %s", name, peer);
	syslog(LOG_AUTH | LOG_WARNING, line); // expect: format-string
}

static const char *const ev_fmt[EV_COUNT] = {
	[EV_LOGIN]  = "login: user \"%.32s\" from %s",
	[EV_LOGOUT] = "logout: user \"%.32s\" from %s",
	[EV_REBOOT] = "reboot requested by \"%.32s\" from %s",
};

void ok_audit_event(enum audit_ev ev, const char *name, const char *peer)
{
	if ((unsigned)ev >= EV_COUNT)
		return;
	syslog(LOG_AUTH | LOG_NOTICE, ev_fmt[ev], name, peer);
}
