/* Modbus RTU slave with a cellular modem. TI TM4C1294, TivaWare, super-loop. */
#include "fw.h"

void UARTprintf(const char *pcString, ...);
uint32_t SysTickValueGet(void);
void SysCtlDelay(uint32_t ui32Count);
uint16_t mb_crc(const uint8_t *p, uint32_t n);
int mb_reply_exc(uint8_t fn, uint8_t code);
int mb_reply_ok(const uint8_t *hdr, uint8_t n);
void lcd_show_code(uint32_t code);
extern volatile uint32_t g_uptime_s;

#define NREGS    64u
#define REC_MAX  96
#define LINE_MAX_ 80u
enum { EXC_ADDR = 2, EXC_VALUE = 3 };

typedef struct PACKED { uint8_t unit; uint8_t kind; int16_t len; uint8_t data[]; } rec_t;
typedef struct { uint8_t unit; uint16_t len; uint8_t data[REC_MAX]; } rec_slot_t;
typedef struct { char buf[256]; volatile uint8_t head, tail; } ring_t;

static uint16_t hold[NREGS];
static rec_slot_t slots[8];
static uint8_t slot_next;
static ring_t modem_rx;
static uint32_t pair_code;

#define BE16(p) ((uint16_t)((p)[0] << 8 | (p)[1]))

/* unit | 0x10 | start(2) | qty(2) | bytes | data... | crc(2) */
int bad_rtu_write_regs(const uint8_t *f, uint32_t n)
{
    uint16_t start, qty;

    if (n < 9 || mb_crc(f, n) != 0 || n < 9u + f[6])
        return -1;
    start = BE16(f + 2);
    qty = BE16(f + 4);
    if (start >= NREGS || qty == 0 || qty > NREGS - start)
        return mb_reply_exc(f[1], EXC_ADDR);
    memcpy(&hold[start], f + 7, f[6]); // expect: tainted-length
    for (uint16_t i = 0; i < qty; i++)
        hold[start + i] = __builtin_bswap16(hold[start + i]);
    return mb_reply_ok(f, 6);
}

int ok_rtu_write_regs(const uint8_t *f, uint32_t n)
{
    uint16_t start, qty;

    if (n < 9 || mb_crc(f, n) != 0 || n < 9u + f[6])
        return -1;
    start = BE16(f + 2);
    qty = BE16(f + 4);
    if (start >= NREGS || qty == 0 || qty > NREGS - start)
        return mb_reply_exc(f[1], EXC_ADDR);
    if (f[6] != qty * 2u)
        return mb_reply_exc(f[1], EXC_VALUE);
    memcpy(&hold[start], f + 7, f[6]);
    for (uint16_t i = 0; i < qty; i++)
        hold[start + i] = __builtin_bswap16(hold[start + i]);
    return mb_reply_ok(f, 6);
}

int bad_rtu_record(const uint8_t *f, int n)
{
    const rec_t *r = (const rec_t *)f;
    rec_slot_t *s = &slots[slot_next % 8u];

    if (n < (int)sizeof *r)
        return -1;
    if (r->len > REC_MAX || r->len > n - (int)sizeof *r)
        return -1;
    s->unit = r->unit;
    memcpy(s->data, r->data, r->len); // expect: signed-length
    s->len = (uint16_t)r->len;
    slot_next++;
    return 0;
}

int ok_rtu_record(const uint8_t *f, int n)
{
    const rec_t *r = (const rec_t *)f;
    rec_slot_t *s = &slots[slot_next % 8u];
    uint16_t len;

    if (n < (int)sizeof *r)
        return -1;
    len = (uint16_t)r->len;
    if (len > REC_MAX || len > n - (int)sizeof *r)
        return -1;
    s->unit = r->unit;
    memcpy(s->data, r->data, len);
    s->len = len;
    slot_next++;
    return 0;
}

static bool modem_line(char out[LINE_MAX_])
{
    uint32_t n = 0;

    while (modem_rx.tail != modem_rx.head && n < LINE_MAX_ - 1) {
        char c = modem_rx.buf[modem_rx.tail++];
        if (c == '\n')
            break;
        if (c != '\r')
            out[n++] = c;
    }
    out[n] = '\0';
    return n > 0;
}

void bad_rtu_modem_poll(void)
{
    char line[LINE_MAX_];

    while (modem_line(line)) {
        if (strncmp(line, "+CREG:", 6) == 0)
            continue;
        UARTprintf("modem> ");
        UARTprintf(line); // expect: format-string
        UARTprintf("\n");
    }
}

void ok_rtu_modem_poll(void)
{
    static const char *const fmt[] = { "modem> %s\n", "sms> %s\n", "err> %s\n" };
    char line[LINE_MAX_];

    while (modem_line(line)) {
        unsigned k = strncmp(line, "+CMT", 4) == 0 ? 1 : strncmp(line, "ERROR", 5) == 0 ? 2 : 0;
        UARTprintf(fmt[k], line);
    }
}

/* Six digits on the LCD; whoever types them into the web portal becomes the owner. */
void bad_rtu_pair_start(void)
{
    srand(SysTickValueGet() ^ g_uptime_s);
    pair_code = (uint32_t)rand() % 1000000u; // expect: weak-rng
    lcd_show_code(pair_code);
}

/* Random gap before a retry so that slaves on one bus do not collide again. */
void ok_rtu_retry_gap(uint8_t attempt)
{
    uint32_t span = 1u << MIN(attempt, 6);

    srand(SysTickValueGet());
    SysCtlDelay(40000u * (1u + (uint32_t)rand() % span));
}
