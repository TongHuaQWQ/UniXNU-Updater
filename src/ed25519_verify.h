/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/*
 * ed25519_verify.h — Standalone RFC 8032 Ed25519 signature verification (verify-only).
 * Zero external dependencies (pure C, embedded FIPS 180-4 SHA-512).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define UNIXNU_ED25519_PUBKEY_LEN 32u
#define UNIXNU_ED25519_SIG_LEN    64u

/*
 * Returns 1 if `sig` is a valid canonical RFC 8032 Ed25519 signature of
 * `msg[0..msgLen-1]` under `pubKey[0..31]`; returns 0 otherwise.
 */
int unixnu_ed25519_verify(const uint8_t sig[UNIXNU_ED25519_SIG_LEN],
                          const uint8_t *msg,
                          size_t msgLen,
                          const uint8_t pubKey[UNIXNU_ED25519_PUBKEY_LEN]);

#ifdef __cplusplus
}
#endif
