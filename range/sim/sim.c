/* Host stand-in for the drone's flash controller, UART, SD card and CPU reset.
 *
 * One run of the program is one power-on. Flash lives in files, so it survives
 * between runs the way real flash does. Test hooks, all through the environment:
 *
 *   SIM_DIR         folder holding flash.bin and card.bin
 *   SIM_POWER_CUT   die just after this many flash writes
 *   SIM_CARD_SWAP   after this many card reads, serve card_swap.bin instead
 *   SIM_SRAM_DUMP   write the stack RAM to this file at exit, like a debug probe would
 *   SIM_CYCLES      write the cost of memcmp calls to this file, one number per run
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/random.h>
#include <ucontext.h>
#include <unistd.h>

#include "hal.h"

#undef memcmp

#define FLASH_BASE 0x08000000u
#define FLASH_SIZE 0x00100000u
#define CARD_BASE 0x90000000u
#define CARD_SIZE 0x00020000u
#define SRAM_SIZE (256 * 1024)

int firmware_main(void);

static uint8_t flash[FLASH_SIZE], card[CARD_SIZE];
static uint8_t sram[SRAM_SIZE] __attribute__((aligned(16)));
static int flash_writes, card_reads;
static unsigned long cycles;

static const char *path(const char *name) {
    static char buf[4096];
    const char *dir = getenv("SIM_DIR");
    snprintf(buf, sizeof(buf), "%s/%s", dir ? dir : ".", name);
    return buf;
}

static void load(const char *name, uint8_t *to, size_t size, int fill) {
    memset(to, fill, size);
    FILE *f = fopen(path(name), "rb");
    if (f) {
        size_t got = fread(to, 1, size, f);
        (void)got;
        fclose(f);
    }
}

static void save_to(const char *file, const void *data, size_t size) {
    FILE *f = fopen(file, "wb");
    if (!f || fwrite(data, 1, size, f) != size) {
        perror(file);
        _exit(3);
    }
    fclose(f);
}

static void power_off(int code) {
    save_to(path("flash.bin"), flash, sizeof(flash));
    if (getenv("SIM_SRAM_DUMP"))
        save_to(getenv("SIM_SRAM_DUMP"), sram, sizeof(sram));
    if (getenv("SIM_CYCLES")) {
        char text[32];
        save_to(getenv("SIM_CYCLES"), text, (size_t)snprintf(text, sizeof(text), "%lu\n", cycles));
    }
    fflush(stderr);
    _exit(code);
}

static uint8_t *at(uint32_t addr, size_t len, uint8_t *mem, uint32_t base, size_t size) {
    if (addr < base || addr - base > size || len > size - (addr - base)) {
        fprintf(stderr, "BUS FAULT at 0x%08x\n", addr);
        power_off(4);
    }
    return mem + (addr - base);
}

void uart_read(void *buf, size_t len) {
    uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = read(0, p, len);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            power_off(0); /* host closed the port */
        }
        p += n;
        len -= (size_t)n;
    }
}

void uart_write(const void *buf, size_t len) {
    const uint8_t *p = buf;
    while (len > 0) {
        ssize_t n = write(1, p, len);
        if (n <= 0)
            power_off(0);
        p += n;
        len -= (size_t)n;
    }
}

void log_print(const char *text) { fprintf(stderr, "%s\n", text); }

void log_hex(const char *label, const void *data, size_t len) {
    fprintf(stderr, "%s", label);
    for (size_t i = 0; i < len; i++)
        fprintf(stderr, "%02x", ((const uint8_t *)data)[i]);
    fputc('\n', stderr);
}

void flash_read(uint32_t addr, void *buf, size_t len) {
    memcpy(buf, at(addr, len, flash, FLASH_BASE, FLASH_SIZE), len);
}

void flash_write(uint32_t addr, const void *buf, size_t len) {
    memcpy(at(addr, len, flash, FLASH_BASE, FLASH_SIZE), buf, len);
    const char *cut = getenv("SIM_POWER_CUT");
    if (cut && ++flash_writes == atoi(cut)) {
        fprintf(stderr, "POWER LOST\n");
        power_off(5);
    }
}

void flash_erase(uint32_t addr, size_t len) {
    memset(at(addr, len, flash, FLASH_BASE, FLASH_SIZE), 0xFF, len);
}

void ext_flash_read(uint32_t addr, void *buf, size_t len) {
    const char *swap = getenv("SIM_CARD_SWAP");
    if (swap && card_reads++ == atoi(swap))
        load("card_swap.bin", card, sizeof(card), 0xFF);
    memcpy(buf, at(addr, len, card, CARD_BASE, CARD_SIZE), len);
}

void trng_read(void *buf, size_t len) {
    if (getrandom(buf, len, 0) != (ssize_t)len)
        power_off(3);
}

void secure_wipe(void *buf, size_t len) {
    volatile uint8_t *p = buf;
    while (len--)
        *p++ = 0;
}

/* The firmware's memcmp calls land here (-Dmemcmp=sim_memcmp), so that a test can
 * read the time a comparison took instead of having to measure it. */
int sim_memcmp(const void *a, const void *b, size_t len) {
    const uint8_t *x = a, *y = b;
    for (size_t i = 0; i < len; i++) {
        cycles++;
        if (x[i] != y[i])
            return x[i] - y[i];
    }
    return 0;
}

static void boot(const char *from, const uint8_t *image) {
    char banner[33] = {0};
    memcpy(banner, image, 32);
    for (int i = 0; i < 32; i++) {
        if (banner[i] && (banner[i] < 32 || banner[i] > 126))
            banner[i] = '?';
    }
    fprintf(stderr, "BOOT %s: %s\n", from, banner);
    power_off(0);
}

void cpu_jump(uint32_t addr) { boot("flash", at(addr, 32, flash, FLASH_BASE, FLASH_SIZE)); }

void cpu_jump_ram(const void *code) { boot("ram", code); }

static void run(void) {
    firmware_main();
    power_off(0);
}

int main(void) {
    load("flash.bin", flash, sizeof(flash), 0xFF);
    load("card.bin", card, sizeof(card), 0xFF);
#ifndef SIM_NATIVE_STACK
    /* Run the firmware on our own array, so its stack can be dumped afterwards. */
    static ucontext_t fw, back;
    getcontext(&fw);
    fw.uc_stack.ss_sp = sram;
    fw.uc_stack.ss_size = sizeof(sram);
    fw.uc_link = &back;
    makecontext(&fw, run, 0);
    swapcontext(&back, &fw);
#endif
    run();
}
