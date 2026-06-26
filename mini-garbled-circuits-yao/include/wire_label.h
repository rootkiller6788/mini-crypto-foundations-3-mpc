/*
 * wire_label.h - Wire Labels and Key Management for Garbled Circuits
 *
 * L1 Definitions: GarbledCircuitWire, WireLabelPair, GarbledInputEncoding
 * L3 Mathematical Structures: AES-key-sized labels, select bits, dual-key structure
 *
 * In Yao's garbled circuit construction, each wire w in the boolean circuit
 * is assigned two random k-bit labels:
 *   - k_w^0 : label representing logical 0 on wire w
 *   - k_w^1 : label representing logical 1 on wire w
 *
 * Labels are INDISTINGUISHABLE without knowing the mapping sigma_w.
 * The evaluator learns exactly ONE label per wire, which reveals nothing about
 * the actual wire value.
 *
 * With POINT-AND-PERMUTE (Beaver-Micali-Rogaway 1990):
 *   Each label has an appended "select bit" p_w^b.
 *   The select bits determine garbled table row ordering, allowing the
 *   evaluator to identify which row to decrypt without extra communication.
 *   Constraint: p_w^0 != p_w^1 (but the specific mapping is random).
 *
 * With FREE-XOR (Kolesnikov-Schneider 2008):
 *   Wire labels for XOR gates satisfy: k_c^0 = k_a^0 XOR k_b^0
 *   and k_c^1 = k_c^0 XOR R where R is a global random offset.
 *   This eliminates encryption for XOR gates entirely.
 *
 * Label length: 128 bits (16 bytes) - matches AES key size.
 * The select bit adds 1 extra bit per label.
 *
 * References:
 *   Yao (FOCS 1986) - original garbled circuit protocol
 *   Beaver-Micali-Rogaway (STOC 1990) - point-and-permute
 *   Kolesnikov-Schneider (ICALP 2008) - Free-XOR
 *   Bellare-Hoang-Rogaway (CCS 2012) - foundations of garbling
 *
 * Courses: Stanford CS355, MIT 6.875, Berkeley CS276, Princeton COS 551
 */

#ifndef WIRE_LABEL_H
#define WIRE_LABEL_H

#include <stdint.h>
#include <stddef.h>

#define WIRE_LABEL_BYTES  16
#define WIRE_LABEL_BITS   128

typedef struct {
    uint8_t bytes[WIRE_LABEL_BYTES];
} WireLabel;

typedef struct {
    WireLabel label0;
    WireLabel label1;
} WireLabelPair;

typedef struct {
    int select0;
    int select1;
} WirePermBits;

typedef struct {
    WireLabel label;
    int       select_bit;
} WireEncoding;

typedef struct {
    WireEncoding enc0;
    WireEncoding enc1;
} WireEncodingPair;

typedef struct {
    WireLabel global_offset;
    int       has_free_xor;
} FreeXORParams;

/* L1-L2: Wire Label Generation and Management */
WireLabel wl_random_label(void);
WireLabel wl_seeded_label(uint64_t seed);
WireLabelPair wl_generate_pair(const FreeXORParams* free_xor);
WireLabelPair wl_generate_free_xor_pair(const WireLabel* global_offset);
WireLabel wl_complement(const WireLabel* label, const WireLabel* global_offset);
WireLabel wl_xor(const WireLabel* a, const WireLabel* b);
int wl_equal(const WireLabel* a, const WireLabel* b);
void wl_copy(WireLabel* dst, const WireLabel* src);
void wl_clear(WireLabel* label);

/* L5: Point-and-Permute Methods */
WirePermBits wl_random_perm_bits(void);
int wl_extract_select_bit(const WireLabel* label);
WireEncoding wl_make_encoding(const WireLabel* label);
WireEncodingPair wl_make_encoding_pair(const WireLabelPair* pair);

/* L7: Wire label encoding for MPC inputs */
WireEncoding wl_encode_boolean(int logical_value, const WireEncodingPair* pair);
int wl_decode_boolean(const WireEncoding* enc, const WireEncodingPair* pair);
void wl_to_hex(const WireLabel* label, char* out);
int wl_from_hex(WireLabel* label, const char* hex);

/* L8: Advanced label manipulation */
WireLabel wl_double(const WireLabel* label);
WireLabel wl_hash(const WireLabel* key, int gate_id, int tweak);
int wl_compare(const WireLabel* a, const WireLabel* b);
uint32_t wl_hash_to_nonce(const WireLabel* label);

#endif /* WIRE_LABEL_H */
