#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define CRYPTO_AES256_KEY_SIZE 32
#define CRYPTO_GCM_IV_SIZE     12
#define CRYPTO_GCM_TAG_SIZE    16
#define CRYPTO_OVERHEAD        (CRYPTO_GCM_IV_SIZE + CRYPTO_GCM_TAG_SIZE)

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Generates a cryptographically secure 256-bit (32-byte) AES key.
 * Returns 0 on success, -1 on failure.
 */
int crypto_gen_aes256_key(uint8_t key[CRYPTO_AES256_KEY_SIZE]);

/**
 * Encrypts `in_path` into `out_path` using streaming AES-256-GCM.
 * Output file layout: [12-byte IV][ciphertext][16-byte GCM tag]
 * Returns 0 on success, -1 on failure (deletes partial `out_path` on error).
 */
int crypto_gen_enc(const uint8_t key[CRYPTO_AES256_KEY_SIZE],
                   const char *in_path,
                   const char *out_path);

/**
 * Decrypts `in_path` into `out_path` using streaming AES-256-GCM.
 * Verifies the 16-byte GCM authentication tag before committing output.
 * Returns 0 on success, -1 on auth/I/O failure (deletes `out_path` on error).
 */
int crypto_gen_dec(const uint8_t key[CRYPTO_AES256_KEY_SIZE],
                   const char *in_path,
                   const char *out_path);
void crypto_hex_encode(const uint8_t *in, size_t len, char *out);

#ifdef __cplusplus
}
#endif

#endif /* CRYPTO_H */
