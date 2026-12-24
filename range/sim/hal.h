/* Hardware the bootloader expects. On the host, sim.c stands in for it. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

void uart_read(void *buf, size_t len);
void uart_write(const void *buf, size_t len);
void log_print(const char *text);
void log_hex(const char *label, const void *data, size_t len);

void flash_read(uint32_t addr, void *buf, size_t len);
void flash_write(uint32_t addr, const void *buf, size_t len);
void flash_erase(uint32_t addr, size_t len);
void ext_flash_read(uint32_t addr, void *buf, size_t len);

void trng_read(void *buf, size_t len);
void secure_wipe(void *buf, size_t len);

void cpu_jump(uint32_t addr);
void cpu_jump_ram(const void *code);
