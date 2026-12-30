#include "btc.h"

#include <string.h>
#include <openssl/bn.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

/* -------------------------------------------------------------------------- */
/* Hashing Helpers (OpenSSL 3.x EVP API)                                      */
/* -------------------------------------------------------------------------- */

static bool sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    unsigned int out_len = 0;
    return EVP_Digest(data, len, out, &out_len, EVP_sha256(), NULL) == 1 && out_len == 32;
}

static bool hash160_bytes(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint8_t sha[32];
    if (!sha256_bytes(data, len, sha)) {
        return false;
    }

    EVP_MD *rmd = EVP_MD_fetch(NULL, "RIPEMD160", NULL);
    if (!rmd) {
        return false;
    }

    unsigned int out_len = 0;
    int ok = EVP_Digest(sha, sizeof(sha), out, &out_len, rmd, NULL);
    EVP_MD_free(rmd);

    OPENSSL_cleanse(sha, sizeof(sha));
    return ok == 1 && out_len == 20;
}

/* -------------------------------------------------------------------------- */
/* Base58Check Encoding (for Compressed WIF)                                  */
/* -------------------------------------------------------------------------- */

static bool base58check_encode(const uint8_t *payload, size_t payload_len, char *out, size_t out_cap) {
    static const char ALPHABET[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

    if (payload_len > 64) {
        return false;
    }

    uint8_t buf[68];
    uint8_t h1[32], h2[32];

    memcpy(buf, payload, payload_len);
    if (!sha256_bytes(payload, payload_len, h1) || !sha256_bytes(h1, 32, h2)) {
        OPENSSL_cleanse(buf, sizeof(buf));
        return false;
    }
    memcpy(buf + payload_len, h2, 4);

    size_t total_len = payload_len + 4;

    /* Count leading zero bytes */
    size_t zeros = 0;
    while (zeros < total_len && buf[zeros] == 0) {
        zeros++;
    }

    /* Base conversion buffer: ceil(total_len * 138 / 100) + 1 */
    uint8_t b58[128] = {0};
    size_t b58_len = 0;

    for (size_t i = zeros; i < total_len; i++) {
        uint32_t carry = buf[i];
        size_t j = 0;
        for (size_t k = 0; k < b58_len || carry != 0; k++, j++) {
            if (j >= sizeof(b58)) {
                OPENSSL_cleanse(buf, sizeof(buf));
                OPENSSL_cleanse(b58, sizeof(b58));
                return false;
            }
            uint32_t val = (uint32_t)b58[j] * 256U + carry;
            b58[j] = (uint8_t)(val % 58U);
            carry = val / 58U;
        }
        b58_len = j;
    }

    size_t final_len = zeros + b58_len;
    if (final_len + 1 > out_cap) {
        OPENSSL_cleanse(buf, sizeof(buf));
        OPENSSL_cleanse(b58, sizeof(b58));
        return false;
    }

    size_t pos = 0;
    for (size_t i = 0; i < zeros; i++) {
        out[pos++] = '1';
    }
    for (size_t i = 0; i < b58_len; i++) {
        out[pos++] = ALPHABET[b58[b58_len - 1 - i]];
    }
    out[pos] = '\0';

    OPENSSL_cleanse(buf, sizeof(buf));
    OPENSSL_cleanse(b58, sizeof(b58));
    return true;
}

/* -------------------------------------------------------------------------- */
/* Bech32 Encoding (BIP-173 for Native SegWit v0 'bc1q...')                   */
/* -------------------------------------------------------------------------- */

static uint32_t bech32_polymod(const uint8_t *values, size_t len) {
    static const uint32_t GEN[5] = {
        0x3b6a57b2U, 0x26508e6dU, 0x1ea119faU, 0x3d4233ddU, 0x2a1462b3U
    };
    uint32_t chk = 1;
    for (size_t i = 0; i < len; i++) {
        uint8_t top = (uint8_t)(chk >> 25);
        chk = ((chk & 0x1ffffffU) << 5) ^ values[i];
        for (int b = 0; b < 5; b++) {
            if ((top >> b) & 1U) {
                chk ^= GEN[b];
            }
        }
    }
    return chk;
}

static void bech32_hrp_expand(const char *hrp, size_t hrp_len, uint8_t *out) {
    for (size_t i = 0; i < hrp_len; i++) {
        out[i] = (uint8_t)(hrp[i] >> 5);
    }
    out[hrp_len] = 0;
    for (size_t i = 0; i < hrp_len; i++) {
        out[hrp_len + 1 + i] = (uint8_t)(hrp[i] & 0x1f);
    }
}

static bool convert_bits_8to5(const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len) {
    uint32_t acc = 0;
    int bits = 0;
    size_t idx = 0;

    for (size_t i = 0; i < in_len; i++) {
        acc = (acc << 8) | in[i];
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out[idx++] = (uint8_t)((acc >> bits) & 0x1fU);
        }
    }
    if (bits > 0) {
        out[idx++] = (uint8_t)((acc << (5 - bits)) & 0x1fU);
    }

    *out_len = idx;
    return true;
}

static bool segwit_v0_encode(const char *hrp, const uint8_t prog[20], char *out, size_t out_cap) {
    static const char CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    size_t hrp_len = strlen(hrp);

    uint8_t data[33]; /* 1 witness version + 32 5-bit values */
    size_t conv_len = 0;
    data[0] = 0; /* Witness version 0 */

    if (!convert_bits_8to5(prog, 20, data + 1, &conv_len) || conv_len != 32) {
        return false;
    }

    size_t data_len = 1 + conv_len;
    size_t total_len = hrp_len + 1 + data_len + 6;
    if (total_len + 1 > out_cap) {
        return false;
    }

    /* Checksum input: hrp_expand (2 * hrp_len + 1) + data (33) + 6 zero bytes */
    uint8_t chk_buf[64];
    size_t exp_len = 2 * hrp_len + 1;
    if (exp_len + data_len + 6 > sizeof(chk_buf)) {
        return false;
    }

    bech32_hrp_expand(hrp, hrp_len, chk_buf);
    memcpy(chk_buf + exp_len, data, data_len);
    memset(chk_buf + exp_len + data_len, 0, 6);

    uint32_t polymod = bech32_polymod(chk_buf, exp_len + data_len + 6) ^ 1U;

    size_t pos = 0;
    for (size_t i = 0; i < hrp_len; i++) {
        out[pos++] = hrp[i];
    }
    out[pos++] = '1';
    for (size_t i = 0; i < data_len; i++) {
        out[pos++] = CHARSET[data[i]];
    }
    for (int i = 0; i < 6; i++) {
        out[pos++] = CHARSET[(polymod >> (5 * (5 - i))) & 0x1fU];
    }
    out[pos] = '\0';

    return true;
}

/* -------------------------------------------------------------------------- */
/* Public API                                                                 */
/* -------------------------------------------------------------------------- */

bool btc_generate_wallet(btc_wallet_t *out) {
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));

    bool ok = false;
    EC_GROUP *group = NULL;
    EC_POINT *pub_pt = NULL;
    BN_CTX *ctx = NULL;
    BIGNUM *priv_bn = NULL;
    const BIGNUM *order = NULL;

    group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    ctx = BN_CTX_new();
    priv_bn = BN_secure_new();
    if (!group || !ctx || !priv_bn) {
        goto cleanup;
    }

    order = EC_GROUP_get0_order(group);
    if (!order) {
        goto cleanup;
    }

    /* Generate valid 256-bit private key: 1 <= priv < secp256k1_order */
    do {
        if (RAND_priv_bytes(out->priv_raw, sizeof(out->priv_raw)) != 1) {
            goto cleanup;
        }
        if (!BN_bin2bn(out->priv_raw, sizeof(out->priv_raw), priv_bn)) {
            goto cleanup;
        }
    } while (BN_is_zero(priv_bn) || BN_cmp(priv_bn, order) >= 0);

    /* Derive compressed 33-byte public key */
    pub_pt = EC_POINT_new(group);
    if (!pub_pt) {
        goto cleanup;
    }
    if (EC_POINT_mul(group, pub_pt, priv_bn, NULL, NULL, ctx) != 1) {
        goto cleanup;
    }
    if (EC_POINT_point2oct(group, pub_pt, POINT_CONVERSION_COMPRESSED,
                           out->pub_comp, sizeof(out->pub_comp), ctx) != sizeof(out->pub_comp)) {
        goto cleanup;
    }

    /* Encode Compressed WIF: [0x80] + [32-byte priv] + [0x01] -> Base58Check */
    uint8_t wif_payload[34];
    wif_payload[0] = 0x80; /* Mainnet prefix */
    memcpy(wif_payload + 1, out->priv_raw, 32);
    wif_payload[33] = 0x01; /* Compressed public key flag */

    bool wif_ok = base58check_encode(wif_payload, sizeof(wif_payload), out->wif, sizeof(out->wif));
    OPENSSL_cleanse(wif_payload, sizeof(wif_payload));
    if (!wif_ok) {
        goto cleanup;
    }

    /* Encode Native SegWit P2WPKH: RIPEMD160(SHA256(pub_comp)) -> Bech32("bc", 0, h160) */
    uint8_t pub_hash160[20];
    if (!hash160_bytes(out->pub_comp, sizeof(out->pub_comp), pub_hash160)) {
        goto cleanup;
    }
    if (!segwit_v0_encode("bc", pub_hash160, out->address, sizeof(out->address))) {
        goto cleanup;
    }

    ok = true;

cleanup:
    if (!ok) {
        OPENSSL_cleanse(out, sizeof(*out));
    }
    EC_POINT_free(pub_pt);
    BN_clear_free(priv_bn);
    BN_CTX_free(ctx);
    EC_GROUP_free(group);
    return ok;
}
