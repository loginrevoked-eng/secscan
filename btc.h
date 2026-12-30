#ifndef BTC_H
#define BTC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t priv_raw[32];   // Raw 32-byte private key
    uint8_t pub_comp[33];   // Compressed 33-byte public key
    char    wif[53];        // Compressed WIF private key ('K...' or 'L...')
    char    address[43];    // Native SegWit P2WPKH address ('bc1q...')
} btc_wallet_t;

// Generates a new Bitcoin private key (WIF) and Native SegWit address (bc1q...).
// Returns true on success, false on failure.
bool btc_generate_wallet(btc_wallet_t *out);

#endif // BTC_H
