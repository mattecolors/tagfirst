/* Prototypes the corpus refers to. tagfirst does not need this file; it is here so
 * that tools which want complete declarations can be run on the same code. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t byte;
typedef struct { uint32_t k[60]; } Aes;
typedef struct { uint32_t s[64]; } Hmac;
typedef struct { uint32_t s[32]; } wc_Sha256;
typedef struct { uint32_t s[32]; } ed25519_key;
typedef struct { uint32_t s[64]; } mbedtls_gcm_context;
typedef struct { uint32_t s[64]; } mbedtls_aes_context;
typedef struct { uint32_t s[64]; } mbedtls_md_context_t;
typedef uint32_t *tc_aes_key_sched_t;
#define WC_SHA256 6
