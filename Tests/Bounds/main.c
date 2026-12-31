// Bounds/main.c
// Runs everything in C with `-fbounds-safety` and the address sanitizer, for all lengths up to a few times the widest loop. Reading or writing
// outside of what it was given ends the program. Tools/audit.sh runs it.

#include "timingsafe_shim.h"
#include <stdio.h>

static bool same(const uint8_t *__counted_by(n) a, const uint8_t *__counted_by(n) b, long n) { return n == 0 || memcmp(a, b, (size_t)n) == 0; }

int main(void) {
    int failed = 0;
    uint8_t key[32], nonce[12], tag[16];
    ct_random_bytes(key, 32); ct_random_bytes(nonce, 12);
    for (long n = 0; n <= 700; n++) {
        // Exactly as large as they are said to be, so that not a single byte is there by chance.
        uint8_t *__bidi_indexable text = malloc((size_t)n), *__bidi_indexable sealed = malloc((size_t)n), *__bidi_indexable opened = malloc((size_t)n);
        long extra = n % 67;
        uint8_t *__bidi_indexable aad = malloc((size_t)extra);
        ct_random_bytes(text, n); ct_random_bytes(aad, extra);
        for (int size = 16; size <= 32; size += 16) {
            bool isFine = ct_aes_gcm_seal_hw(key, size, nonce, 12, aad, extra, text, n, sealed, n, tag, 16)
                && ct_aes_gcm_open_hw(key, size, nonce, 12, aad, extra, sealed, n, tag, 16, opened, n) && same(text, opened, n);
            ct_aes_gcm_ctx_t ready;
            uint8_t again[16];
            isFine = isFine && ct_aes_gcm_prepare_key_hw(key, size, &ready, sizeof ready)
                && ct_aes_gcm_seal_prepared_hw(&ready, sizeof ready, nonce, 12, aad, extra, text, n, opened, n, again, 16) && same(sealed, opened, n) && same(tag, again, 16)
                && ct_aes_gcm_open_prepared_hw(&ready, sizeof ready, nonce, 12, aad, extra, sealed, n, tag, 16, opened, n) && same(text, opened, n);
            tag[n % 16] ^= 1;
            isFine = isFine && !ct_aes_gcm_open_hw(key, size, nonce, 12, aad, extra, sealed, n, tag, 16, opened, n);
            if (!isFine) { printf("AES-GCM is wrong at %ld bytes, key of %d\n", n, size); failed = 1; }
        }
        bool isFine = ct_chacha20_poly1305_seal_hw(key, 32, nonce, 12, aad, extra, text, n, sealed, n, tag, 16)
            && ct_chacha20_poly1305_open_hw(key, 32, nonce, 12, aad, extra, sealed, n, tag, 16, opened, n) && same(text, opened, n);
        tag[n % 16] ^= 1;
        isFine = isFine && !ct_chacha20_poly1305_open_hw(key, 32, nonce, 12, aad, extra, sealed, n, tag, 16, opened, n);
        if (!isFine) { printf("ChaCha20-Poly1305 is wrong at %ld bytes\n", n); failed = 1; }
        uint32_t s256[8] = {0};
        uint64_t s512[8] = {0};
        ct_sha256_compress_blocks(s256, sizeof s256, text, n / 64 * 64);
        ct_sha512_compress_blocks(s512, sizeof s512, text, n / 128 * 128);
        free(text); free(sealed); free(opened); free(aad);
    }
    if (!failed) printf("Bounds: right for all lengths\n");
    return failed;
}
