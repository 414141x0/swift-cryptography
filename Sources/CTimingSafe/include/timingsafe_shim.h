// CTimingSafe/include/timingsafe_shim.h
// Thin libSystem-only shim exposing Apple Silicon ARM64 Data Independent Timing (DIT),
// guaranteed secret zeroization (memset_s), constant-time comparison (timingsafe_bcmp),
// and kernel CSPRNG entropy (arc4random_buf) via safe __sized_by / __noescape spans.

#pragma once

#define __STDC_WANT_LIB_EXT1__ 1

#include <lifetimebound.h>
#include <ptrcheck.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <timingsafe.h>
#include "crypto_hw.h"

/// Enables hardware Data Independent Timing (ARM64 PSTATE.DIT) if supported by the CPU.
static inline uint64_t ct_dit_enable(void) {
    return (uint64_t)timingsafe_enable_if_supported();
}

/// Restores the CPU's previous timing-safe state from a token returned by `ct_dit_enable`.
static inline void ct_dit_restore(uint64_t token) {
    timingsafe_restore_if_supported((timingsafe_token_t)token);
}

/// Securely overwrites `n` bytes with zeros using `memset_s` (never elided by dead-store elimination).
static inline void ct_zero(void *__sized_by(n) buf __noescape, long n) {
    if (n > 0) {
        (void)memset_s(buf, (rsize_t)n, 0, (rsize_t)n);
    }
}

/// Overwrites `n` bytes that nobody else has any more with zeros. For the end of a value's life, where Swift only lends them for reading:
/// asked for a mutable span there, an array makes a copy, and only that would be overwritten.
static inline void ct_wipe(const void *__sized_by(n) buf __noescape, long n) {
    if (n > 0) {
        (void)memset_s(__unsafe_forge_bidi_indexable(void *, (uintptr_t)buf, n), (rsize_t)n, 0, (rsize_t)n);
    }
}

/// Constant-time comparison of two equal-length byte spans using `timingsafe_bcmp`.
/// Returns `true` iff all `n` bytes match.
static inline bool ct_equal(
    const void *__sized_by(a_len) a __noescape,
    long a_len,
    const void *__sized_by(b_len) b __noescape,
    long b_len
) {
    if (a_len != b_len) return false;
    if (a_len <= 0) return true;
    return timingsafe_bcmp(a, b, (size_t)a_len) == 0;
}

/// Fills `buf` with cryptographically secure random bytes from the Darwin kernel CSPRNG.
static inline void ct_random_bytes(void *__sized_by(n) buf __noescape, long n) {
    if (n > 0) {
        arc4random_buf(buf, (size_t)n);
    }
}
