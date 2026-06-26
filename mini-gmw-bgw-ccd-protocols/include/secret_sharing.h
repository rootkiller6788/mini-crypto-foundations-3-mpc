/*
 * secret_sharing.h -- Secret Sharing Schemes for MPC
 *
 * L1 Definitions -- Three fundamental secret sharing schemes:
 *
 * 1. ADDITIVE SHARING (over groups):
 *    To share secret s, choose random r_1,...,r_{n-1} and set
 *    r_n = s - (r_1 + ... + r_{n-1}) mod |G|.
 *    Reconstruction: s = sum of all shares.
 *    Threshold: n-out-of-n (all shares needed).
 *
 * 2. XOR SHARING (additive over GF(2)):
 *    To share bit b, choose random bits b_1,...,b_{n-1} and set
 *    b_n = b XOR b_1 XOR ... XOR b_{n-1}.
 *    Used in: GMW protocol for Boolean circuits.
 *    Key property: XOR of shares is free (local computation).
 *
 * 3. SHAMIR THRESHOLD SHARING (t-out-of-n):
 *    To share secret s, choose random polynomial f(x) of degree <= t
 *    with f(0) = s. Party i receives share f(i) for i = 1,...,n.
 *    Reconstruction: Lagrange interpolation using any t+1 shares.
 *
 *    Theorem (Shamir, 1979):
 *      t-out-of-n Shamir sharing is:
 *      - Perfectly correct: any t+1 shares reconstruct s
 *      - Perfectly private: any t shares reveal nothing about s
 *
 * 4. REPLICATED SHARING (3-party): 2-out-of-3 threshold.
 *
 * Reference: Shamir, CACM 1979; Cramer-Damgard-Nielsen Ch.3
 */

#ifndef SECRET_SHARING_H
#define SECRET_SHARING_H

#include "mpc_common.h"
#include <stdint.h>

/* ---- Additive Sharing over GF(p) ---- */
typedef struct {
    int         n_parties;
    FieldElem*  shares;
    FieldElem   secret;
} AdditiveSharing;

AdditiveSharing* additive_share_create(FieldElem secret, int n_parties);
FieldElem        additive_share_reconstruct(const AdditiveSharing* as);
void             additive_share_add(AdditiveSharing* result,
                                    const AdditiveSharing* a,
                                    const AdditiveSharing* b);
void             additive_share_sub(AdditiveSharing* result,
                                    const AdditiveSharing* a,
                                    const AdditiveSharing* b);
void             additive_share_print(const AdditiveSharing* as);
void             additive_share_free(AdditiveSharing* as);

/* ---- XOR Sharing (Additive over GF(2)) ---- */
typedef struct {
    int      n_parties;
    int      n_bits;
    uint8_t* shares;
} XORSharing;

XORSharing* xor_share_create(const uint8_t* secret_bits, int n_bits,
                              int n_parties);
void        xor_share_get_party(const XORSharing* xs, int party,
                                uint8_t* out, int n_bits);
void        xor_share_reconstruct(const XORSharing* xs, uint8_t* out,
                                   int n_bits);
void        xor_share_local_xor(XORSharing* result,
                                const XORSharing* a, const XORSharing* b);
void        xor_share_local_not(XORSharing* result, const XORSharing* a);
void        xor_share_print(const XORSharing* xs);
void        xor_share_free(XORSharing* xs);

/* ---- Shamir Secret Sharing (t-out-of-n) ---- */
typedef struct {
    int         n_parties;
    int         threshold;
    FieldElem*  coeffs;
    FieldElem*  shares;
    FieldElem   secret;
} ShamirSharing;

ShamirSharing* shamir_share_create(FieldElem secret, int threshold,
                                    int n_parties);
FieldElem      shamir_share_reconstruct(const FieldElem* shares,
                                        const int* indices, int k);
FieldElem      shamir_share_reconstruct_full(const ShamirSharing* ss);
FieldElem      shamir_lagrange_coefficient(int i, const int* indices, int k);
void           shamir_share_add(ShamirSharing* result,
                                const ShamirSharing* a, const ShamirSharing* b);
void           shamir_share_scalar_mul(ShamirSharing* result,
                                       const ShamirSharing* a, FieldElem c);
int            shamir_share_validate(const ShamirSharing* ss);
void           shamir_share_print(const ShamirSharing* ss);
void           shamir_share_free(ShamirSharing* ss);

/* ---- Replicated Secret Sharing (3-party) ---- */
typedef struct {
    FieldElem shares[3][2];
    FieldElem secret;
} ReplicatedSharing;

ReplicatedSharing* replicated_share_create(FieldElem secret);
FieldElem          replicated_share_reconstruct(const ReplicatedSharing* rs);
void               replicated_share_print(const ReplicatedSharing* rs);
void               replicated_share_free(ReplicatedSharing* rs);

/* ---- Share Conversion ---- */
void convert_shamir_to_additive(const ShamirSharing* ss, AdditiveSharing* as);
void convert_additive_to_shamir(const AdditiveSharing* as,
                                 ShamirSharing* ss, int threshold);

/* ---- Packed Secret Sharing (Franklin-Yung 1992) ---- */
typedef struct {
    int         n_secrets;
    int         n_parties;
    int         threshold;
    FieldElem*  secrets;
    FieldElem** shares;
} PackedSharing;

PackedSharing* packed_share_create(const FieldElem* secrets, int n_secrets,
                                    int threshold, int n_parties);
int packed_share_reconstruct(const PackedSharing* ps, FieldElem* out);
void packed_share_free(PackedSharing* ps);

#endif /* SECRET_SHARING_H */
