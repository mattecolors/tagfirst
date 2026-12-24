# make            both variants, plain and with sanitizers
# make clean
CC ?= gcc
CFLAGS = -std=gnu11 -O2 -g -Wall -Wextra -Wno-unused-parameter -Icommon -Isim -Ithird_party/tinycrypt/include
SAN = -fsanitize=address,undefined -fno-omit-frame-pointer -DSIM_NATIVE_STACK
FW = -Dmain=firmware_main -Dmemcmp=sim_memcmp
CRYPTO = $(wildcard third_party/tinycrypt/*.c)
DEPS = $(wildcard common/*.h sim/*.h fixed/*.h) Makefile

all: build/vulnerable build/vulnerable-asan build/fixed build/fixed-asan

build/obj/%.o: %.c $(DEPS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(if $(findstring sim/,$<),,$(if $(findstring third_party/,$<),-w,$(FW))) -c $< -o $@

build/obj-asan/%.o: %.c $(DEPS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(SAN) $(if $(findstring sim/,$<),,$(if $(findstring third_party/,$<),-w,$(FW))) -c $< -o $@

define variant
build/$(1): $$(patsubst %.c,build/obj/%.o,$$(wildcard $(1)/*.c) sim/sim.c $$(CRYPTO))
	$$(CC) $$^ -o $$@
build/$(1)-asan: $$(patsubst %.c,build/obj-asan/%.o,$$(wildcard $(1)/*.c) sim/sim.c $$(CRYPTO))
	$$(CC) $$(SAN) $$^ -o $$@
endef
$(eval $(call variant,vulnerable))
$(eval $(call variant,fixed))

clean:
	rm -rf build

.PHONY: all clean
.SECONDARY:
