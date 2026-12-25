/* Serial service console, register level. */
#include "fw.h"

#define APP_BASE   0x08020000u
#define APP_MAX    (64u * 1024u)
#define LED_SLOTS  16

static uint8_t led_pattern[LED_SLOTS];
static char node_name[24];

static uint8_t uart_getc(void)
{
    while (!(USART1->SR & USART_SR_RXNE)) { }
    return (uint8_t)USART1->DR;
}

static void uart_putc(uint8_t c)
{
    while (!(USART1->SR & USART_SR_TXE)) { }
    USART1->DR = c;
}

static void uart_printf(const char *fmt, ...)
{
    char line[96];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    for (const char *p = line; *p; p++)
        uart_putc((uint8_t)*p);
}

static void read_line(char *dst, size_t cap)
{
    size_t i = 0;
    for (;;) {
        char c = (char)uart_getc();
        if (c == '\r' || c == '\n')
            break;
        if (i + 1 < cap)
            dst[i++] = c;
    }
    dst[i] = '\0';
}

static void flash_word(uint32_t addr, uint32_t value)
{
    while (FLASH->SR & FLASH_SR_BSY) { }
    FLASH->CR |= FLASH_CR_PG;
    *(volatile uint32_t *)(uintptr_t)addr = value;
    while (FLASH->SR & FLASH_SR_BSY) { }
    FLASH->CR &= ~FLASH_CR_PG;
}

void bad_set_led_slot(void)
{
    uint8_t slot = uart_getc();
    uint8_t value = uart_getc();
    led_pattern[slot] = value; // expect: tainted-length
    uart_putc('K');
}

void ok_set_led_slot(void)
{
    uint8_t slot = uart_getc() & (LED_SLOTS - 1);
    uint8_t value = uart_getc();
    led_pattern[slot] = value;
    uart_putc('K');
}

void bad_read_note(void)
{
    static uint8_t note[32];
    uint8_t n = uart_getc();
    if (n > sizeof note) {
        uart_putc('E');
        return;
    }
    uint8_t tag = uart_getc();
    uint8_t flags = uart_getc();
    uint8_t body = (uint8_t)(n - 2); // expect: length-overflow
    for (uint8_t i = 0; i < body; i++)
        note[i] = uart_getc();
    uart_printf("note %u/%u len %u\r\n", tag, flags, body);
}

void ok_read_note(void)
{
    static uint8_t note[32];
    uint8_t n = uart_getc();
    if (n < 2 || n > sizeof note) {
        uart_putc('E');
        return;
    }
    uint8_t tag = uart_getc();
    uint8_t flags = uart_getc();
    uint8_t body = (uint8_t)(n - 2);
    for (uint8_t i = 0; i < body; i++)
        note[i] = uart_getc();
    uart_printf("note %u/%u len %u\r\n", tag, flags, body);
}

void bad_load_app(void)
{
    uint32_t size = 0;
    for (int i = 0; i < 4; i++)
        size |= (uint32_t)uart_getc() << (8 * i);
    if (size == 0 || size > APP_MAX || (size & 3u))
        return;

    for (uint32_t off = 0; off < size; off += 4) {
        uint32_t w = 0;
        for (int i = 0; i < 4; i++)
            w |= (uint32_t)uart_getc() << (8 * i);
        flash_word(APP_BASE + off, w); // expect: unverified-image
        uart_putc('.');
    }
    void (*entry)(void) = (void (*)(void))(uintptr_t)(*(volatile uint32_t *)(APP_BASE + 4));
    entry();
}

void bad_cmd_rename(void)
{
    read_line(node_name, sizeof node_name);
    uart_printf("renamed to ");
    uart_printf(node_name); // expect: format-string
    uart_printf("\r\n");
}

void ok_cmd_rename(void)
{
    read_line(node_name, sizeof node_name);
    uart_printf("renamed to ");
    uart_printf("%s", node_name);
    uart_printf("\r\n");
}
