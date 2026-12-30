#include "crypto.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>

#define CRYPTO_CHUNK_SIZE 65536

static int get_file_size(FILE *fp, uint64_t *size_out) {
#if defined(_WIN32)
    if (_fseeki64(fp, 0, SEEK_END) != 0) {
        return -1;
    }
    __int64 pos = _ftelli64(fp);
    if (pos < 0) {
        return -1;
    }
    if (_fseeki64(fp, 0, SEEK_SET) != 0) {
        return -1;
    }
    *size_out = (uint64_t)pos;
    return 0;
#else
    if (fseeko(fp, 0, SEEK_END) != 0) {
        return -1;
    }
    off_t pos = ftello(fp);
    if (pos < 0) {
        return -1;
    }
    if (fseeko(fp, 0, SEEK_SET) != 0) {
        return -1;
    }
    *size_out = (uint64_t)pos;
    return 0;
#endif
}

int crypto_gen_aes256_key(uint8_t key[CRYPTO_AES256_KEY_SIZE]) {
    if (!key) {
        return -1;
    }
    if (RAND_bytes(key, CRYPTO_AES256_KEY_SIZE) != 1) {
        return -1;
    }
    return 0;
}

int crypto_gen_enc(const uint8_t key[CRYPTO_AES256_KEY_SIZE],
                   const char *in_path,
                   const char *out_path) {
    if (!key || !in_path || !out_path) {
        return -1;
    }

    int ret = -1;
    FILE *fin = NULL;
    FILE *fout = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    uint8_t *in_buf = NULL;
    uint8_t *out_buf = NULL;

    uint8_t iv[CRYPTO_GCM_IV_SIZE];
    uint8_t tag[CRYPTO_GCM_TAG_SIZE];

    if (RAND_bytes(iv, CRYPTO_GCM_IV_SIZE) != 1) {
        return -1;
    }

    fin = fopen(in_path, "rb");
    if (!fin) {
        goto cleanup;
    }

    fout = fopen(out_path, "wb");
    if (!fout) {
        goto cleanup;
    }

    in_buf = (uint8_t *)malloc(CRYPTO_CHUNK_SIZE);
    out_buf = (uint8_t *)malloc(CRYPTO_CHUNK_SIZE + EVP_MAX_BLOCK_LENGTH);
    if (!in_buf || !out_buf) {
        goto cleanup;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        goto cleanup;
    }

    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        goto cleanup;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CRYPTO_GCM_IV_SIZE, NULL) != 1) {
        goto cleanup;
    }

    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        goto cleanup;
    }

    if (fwrite(iv, 1, CRYPTO_GCM_IV_SIZE, fout) != CRYPTO_GCM_IV_SIZE) {
        goto cleanup;
    }

    for (;;) {
        size_t n = fread(in_buf, 1, CRYPTO_CHUNK_SIZE, fin);
        if (n > 0) {
            int out_len = 0;
            if (EVP_EncryptUpdate(ctx, out_buf, &out_len, in_buf, (int)n) != 1) {
                goto cleanup;
            }
            if (out_len > 0 && fwrite(out_buf, 1, (size_t)out_len, fout) != (size_t)out_len) {
                goto cleanup;
            }
        }
        if (n < CRYPTO_CHUNK_SIZE) {
            if (ferror(fin)) {
                goto cleanup;
            }
            break;
        }
    }

    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, out_buf, &final_len) != 1) {
        goto cleanup;
    }
    if (final_len > 0 && fwrite(out_buf, 1, (size_t)final_len, fout) != (size_t)final_len) {
        goto cleanup;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, CRYPTO_GCM_TAG_SIZE, tag) != 1) {
        goto cleanup;
    }
    if (fwrite(tag, 1, CRYPTO_GCM_TAG_SIZE, fout) != CRYPTO_GCM_TAG_SIZE) {
        goto cleanup;
    }

    if (fflush(fout) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    free(in_buf);
    free(out_buf);
    if (fin) {
        fclose(fin);
    }
    if (fout) {
        fclose(fout);
        if (ret != 0) {
            remove(out_path);
        }
    }
    return ret;
}

int crypto_gen_dec(const uint8_t key[CRYPTO_AES256_KEY_SIZE],
                   const char *in_path,
                   const char *out_path) {
    if (!key || !in_path || !out_path) {
        return -1;
    }

    int ret = -1;
    FILE *fin = NULL;
    FILE *fout = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    uint8_t *in_buf = NULL;
    uint8_t *out_buf = NULL;

    uint8_t iv[CRYPTO_GCM_IV_SIZE];
    uint8_t tag[CRYPTO_GCM_TAG_SIZE];
    uint64_t total_size = 0;

    fin = fopen(in_path, "rb");
    if (!fin) {
        goto cleanup;
    }

    if (get_file_size(fin, &total_size) != 0 || total_size < CRYPTO_OVERHEAD) {
        goto cleanup;
    }

    uint64_t ct_remaining = total_size - CRYPTO_OVERHEAD;

    if (fread(iv, 1, CRYPTO_GCM_IV_SIZE, fin) != CRYPTO_GCM_IV_SIZE) {
        goto cleanup;
    }

    fout = fopen(out_path, "wb");
    if (!fout) {
        goto cleanup;
    }

    in_buf = (uint8_t *)malloc(CRYPTO_CHUNK_SIZE);
    out_buf = (uint8_t *)malloc(CRYPTO_CHUNK_SIZE + EVP_MAX_BLOCK_LENGTH);
    if (!in_buf || !out_buf) {
        goto cleanup;
    }

    ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        goto cleanup;
    }

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) {
        goto cleanup;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, CRYPTO_GCM_IV_SIZE, NULL) != 1) {
        goto cleanup;
    }

    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) {
        goto cleanup;
    }

    while (ct_remaining > 0) {
        size_t to_read = (ct_remaining > CRYPTO_CHUNK_SIZE)
                             ? CRYPTO_CHUNK_SIZE
                             : (size_t)ct_remaining;
        size_t n = fread(in_buf, 1, to_read, fin);
        if (n != to_read) {
            goto cleanup;
        }
        int out_len = 0;
        if (EVP_DecryptUpdate(ctx, out_buf, &out_len, in_buf, (int)n) != 1) {
            goto cleanup;
        }
        if (out_len > 0 && fwrite(out_buf, 1, (size_t)out_len, fout) != (size_t)out_len) {
            goto cleanup;
        }
        ct_remaining -= n;
    }

    if (fread(tag, 1, CRYPTO_GCM_TAG_SIZE, fin) != CRYPTO_GCM_TAG_SIZE) {
        goto cleanup;
    }

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, CRYPTO_GCM_TAG_SIZE, tag) != 1) {
        goto cleanup;
    }

    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx, out_buf, &final_len) <= 0) {
        goto cleanup;
    }
    if (final_len > 0 && fwrite(out_buf, 1, (size_t)final_len, fout) != (size_t)final_len) {
        goto cleanup;
    }

    if (fflush(fout) != 0) {
        goto cleanup;
    }

    ret = 0;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    free(in_buf);
    free(out_buf);
    if (fin) {
        fclose(fin);
    }
    if (fout) {
        fclose(fout);
        if (ret != 0) {
            remove(out_path);
        }
    }
    return ret;
}
void crypto_hex_encode(const uint8_t *in, size_t len, char *out)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hex[(in[i] >> 4) & 0x0F];
        out[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out[len * 2] = '\0';
}
