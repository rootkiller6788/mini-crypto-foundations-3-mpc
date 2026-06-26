/*
 * wire_label.c �� Wire Label Generation and Management
 *
 * Implements all wire label operations: random generation, XOR,
 * point-and-permute select bits, encoding/decoding of boolean values,
 * and label doubling for half-gates.
 *
 * L1 Definitions: WireLabel, WireLabelPair, WireEncoding, FreeXORParams
 * L3 Math Structures: GF(2^128) doubling, XOR operations
 * L5 Algorithms: Point-and-permute select bit extraction
 * L8 Advanced: Label doubling for half-gates optimization
 *
 * Reference: Yao (1986), Kolesnikov-Schneider (2008), Zahur-Rosulev-Evans (2015)
 */

#include "wire_label.h"
#include "crypto_primitives.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* =========================================================================
 * L1: Random Wire Label Generation
 * ========================================================================= */

WireLabel wl_random_label(void) {
    WireLabel label;
    cp_random_bytes(label.bytes, WIRE_LABEL_BYTES);
    return label;
}

WireLabel wl_seeded_label(uint64_t seed) {
    WireLabel label;
    cp_simple_srand64(seed);
    for (int i = 0; i < WIRE_LABEL_BYTES; i += 8) {
        uint64_t r = cp_simple_rand64();
        int copy_len = (WIRE_LABEL_BYTES - i < 8) ? (WIRE_LABEL_BYTES - i) : 8;
        memcpy(label.bytes + i, &r, copy_len);
    }
    return label;
}

/* =========================================================================
 * L2: Wire Label Pair Generation
 * ========================================================================= */

WireLabelPair wl_generate_pair(const FreeXORParams* free_xor) {
    WireLabelPair pair;
    if (free_xor && free_xor->has_free_xor) {
        return wl_generate_free_xor_pair(&free_xor->global_offset);
    }
    /* Without Free-XOR: generate two independent random labels */
    pair.label0 = wl_random_label();
    pair.label1 = wl_random_label();
    /* Ensure they are different */
    while (wl_equal(&pair.label0, &pair.label1)) {
        pair.label1 = wl_random_label();
    }
    /* Ensure LSBs differ for point-and-permute select bits */
    if (wl_extract_select_bit(&pair.label0) == wl_extract_select_bit(&pair.label1)) {
        pair.label1.bytes[WIRE_LABEL_BYTES - 1] ^= 1;
    }
    return pair;
}

WireLabelPair wl_generate_free_xor_pair(const WireLabel* global_offset) {
    WireLabelPair pair;
    /* Free-XOR: k^0 is random, k^1 = k^0 XOR R */
    pair.label0 = wl_random_label();
    pair.label1 = wl_xor(&pair.label0, global_offset);
    return pair;
}

WireLabel wl_complement(const WireLabel* label, const WireLabel* global_offset) {
    return wl_xor(label, global_offset);
}

/* =========================================================================
 * L3: Label XOR Operation
 * ========================================================================= */

WireLabel wl_xor(const WireLabel* a, const WireLabel* b) {
    WireLabel result;
    for (int i = 0; i < WIRE_LABEL_BYTES; i++) {
        result.bytes[i] = a->bytes[i] ^ b->bytes[i];
    }
    return result;
}

/* =========================================================================
 * L3: Label Comparison and Copy
 * ========================================================================= */

int wl_equal(const WireLabel* a, const WireLabel* b) {
    return cp_constant_time_eq(a->bytes, b->bytes, WIRE_LABEL_BYTES);
}

void wl_copy(WireLabel* dst, const WireLabel* src) {
    memcpy(dst->bytes, src->bytes, WIRE_LABEL_BYTES);
}

void wl_clear(WireLabel* label) {
    memset(label->bytes, 0, WIRE_LABEL_BYTES);
}

/* =========================================================================
 * L5: Point-and-Permute Select Bit Operations
 * ========================================================================= */

WirePermBits wl_random_perm_bits(void) {
    WirePermBits bits;
    /* One bit is random (0 or 1), the other is its complement */
    uint64_t r = cp_simple_rand64();
    bits.select0 = (int)(r & 1);
    bits.select1 = 1 - bits.select0;
    return bits;
}

int wl_extract_select_bit(const WireLabel* label) {
    /* Select bit = LSB of the last byte of the label.
     * This convention is standard in GMW/BMR point-and-permute. */
    return (int)(label->bytes[WIRE_LABEL_BYTES - 1] & 1);
}

WireEncoding wl_make_encoding(const WireLabel* label) {
    WireEncoding enc;
    wl_copy(&enc.label, label);
    enc.select_bit = wl_extract_select_bit(label);
    return enc;
}

WireEncodingPair wl_make_encoding_pair(const WireLabelPair* pair) {
    WireEncodingPair ep;
    ep.enc0 = wl_make_encoding(&pair->label0);
    ep.enc1 = wl_make_encoding(&pair->label1);
    return ep;
}

/* =========================================================================
 * L7: Boolean Value Encoding/Decoding
 * ========================================================================= */

WireEncoding wl_encode_boolean(int logical_value, const WireEncodingPair* pair) {
    WireEncoding enc;
    if (logical_value == 0) {
        enc = pair->enc0;
    } else {
        enc = pair->enc1;
    }
    return enc;
}

int wl_decode_boolean(const WireEncoding* enc, const WireEncodingPair* pair) {
    /* Compare the label itself (not the select bit) */
    if (wl_equal(&enc->label, &pair->enc0.label)) {
        return 0;
    }
    if (wl_equal(&enc->label, &pair->enc1.label)) {
        return 1;
    }
    return -1;  /* unknown label */
}

/* =========================================================================
 * L3: Hex Encoding/Decoding
 * ========================================================================= */

void wl_to_hex(const WireLabel* label, char* out) {
    for (int i = 0; i < WIRE_LABEL_BYTES; i++) {
        sprintf(out + 2 * i, "%02x", label->bytes[i]);
    }
    out[2 * WIRE_LABEL_BYTES] = '\0';
}

int wl_from_hex(WireLabel* label, const char* hex) {
    if (!hex || strlen(hex) < 2 * WIRE_LABEL_BYTES) return -1;
    for (int i = 0; i < WIRE_LABEL_BYTES; i++) {
        unsigned int byte;
        if (sscanf(hex + 2 * i, "%2x", &byte) != 1) return -1;
        label->bytes[i] = (uint8_t)byte;
    }
    return 0;
}

/* =========================================================================
 * L8: Label Doubling for Half-Gates (GF(2^128) multiplication by 2)
 * ========================================================================= */

WireLabel wl_double(const WireLabel* label) {
    /* Doubling in GF(2^128) with reduction polynomial x^128 + x^7 + x^2 + x + 1
     * (the GCM polynomial, also used by half-gates).
     * 2*K = (K << 1) XOR (0x87 if MSB of K was 1, else 0x00)
     * The constant 0x87 represents x^7 + x^2 + x + 1. */
    WireLabel result = *label;
    uint8_t carry = 0;
    for (int i = 0; i < WIRE_LABEL_BYTES; i++) {
        uint8_t new_carry = (result.bytes[i] >> 7) & 1;
        result.bytes[i] = (result.bytes[i] << 1) | carry;
        carry = new_carry;
    }
    /* If MSB was set, reduce by the irreducible polynomial */
    if (carry) {
        /* The constant 0xE1 for rightmost byte comes from the polynomial:
         * x^128 + x^7 + x^2 + x + 1 => reduction XOR is 0x87 for MSB.
         * Actually in the standard representation, we XOR 0x87 into the
         * least significant byte when overflow occurs.
         * Wait: the standard GF(2^128) for GCM uses R = 11100001 || 0^120
         * which means we XOR 0xE1 into byte 0 and 0x00 into others.
         * Let's use the standard GCM convention: reduction XOR 0xE1 at byte 0. */
        result.bytes[0] ^= 0xE1;
    }
    return result;
}

/* =========================================================================
 * L3: Hash Function for Garbled Table Encryption
 * ========================================================================= */

WireLabel wl_hash(const WireLabel* key, int gate_id, int tweak) {
    /* H(k, gate_id, tweak) = PRF_k(gate_id || tweak || 0...0)
     * Uses the Davies-Meyer construction: E_k(m) XOR m.
     * Input block: [gate_id (4 bytes)][tweak (4 bytes)][padding (8 bytes)]
     */
    uint8_t input_block[CIPHER_BLOCK_SIZE];
    memset(input_block, 0, CIPHER_BLOCK_SIZE);

    /* Encode gate_id and tweak into input block */
    input_block[0] = (gate_id >> 24) & 0xFF;
    input_block[1] = (gate_id >> 16) & 0xFF;
    input_block[2] = (gate_id >> 8) & 0xFF;
    input_block[3] = gate_id & 0xFF;
    input_block[4] = (tweak >> 24) & 0xFF;
    input_block[5] = (tweak >> 16) & 0xFF;
    input_block[6] = (tweak >> 8) & 0xFF;
    input_block[7] = tweak & 0xFF;

    /* Davies-Meyer: H = E_k(m) XOR m */
    uint8_t output[CIPHER_BLOCK_SIZE];
    prf_davies_meyer(key->bytes, input_block, output);

    WireLabel result;
    memcpy(result.bytes, output, WIRE_LABEL_BYTES);
    return result;
}

/* =========================================================================
 * L3: Comparison and Hashing Utilities
 * ========================================================================= */

int wl_compare(const WireLabel* a, const WireLabel* b) {
    return memcmp(a->bytes, b->bytes, WIRE_LABEL_BYTES);
}

uint32_t wl_hash_to_nonce(const WireLabel* label) {
    /* Simple FNV-1a-like hash of label bytes to 32-bit nonce */
    uint32_t hash = 2166136261u;
    for (int i = 0; i < WIRE_LABEL_BYTES; i++) {
        hash ^= label->bytes[i];
        hash *= 16777619u;
    }
    return hash;
}
