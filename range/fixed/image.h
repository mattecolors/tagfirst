/* The one place where an image is checked and installed. */
#pragma once
#include "board.h"

/* Digest of the given pieces, checked against the update key. Returns 0 if genuine. */
int verify_digest(const uint8_t digest[32], const uint8_t sig[64]);

/* Returns 0 if a signed version number may replace what is installed. */
int check_version(uint32_t version);
