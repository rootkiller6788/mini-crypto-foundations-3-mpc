/*
 * vss_types.h — Core Type Definitions for Verifiable Secret Sharing
 *
 * Defines the fundamental data structures used across all VSS schemes:
 * - Shamir secret sharing (Shamir, 1979)
 * - Feldman VSS (Feldman, 1987)
 * - Pedersen VSS (Pedersen, 1991)
 *
 * Knowledge coverage:
 *   L1: SecretShare, VSSScheme, Participant, Dealer
 *   L2: Threshold scheme (t-of-n), share, reconstruction
 *   L3: Finite field elements, group elements, polynomial coefficients
 *
 * Reference: Goldreich Vol II §7, Ben-Or, Goldwasser, Wigderson (STOC 1988)
 * Courses: MIT 6.876, Stanford CS355, Berkeley CS276
 */

#ifndef VSS_TYPES_H
#define VSS_TYPES_H

#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* ── Error codes ──────────────────────────────────────────── */
typedef enum {
    VSS_OK = 0,
    VSS_ERR_NULL_POINTER = -1,
    VSS_ERR_INVALID_THRESHOLD = -2,
    VSS_ERR_INVALID_PARAM = -3,
    VSS_ERR_INSUFFICIENT_SHARES = -4,
    VSS_ERR_VERIFICATION_FAILED = -5,
    VSS_ERR_SHARE_INVALID = -6,
    VSS_ERR_RECONSTRUCTION_FAILED = -7,
    VSS_ERR_ALLOC_FAILED = -8,
    VSS_ERR_PRIME_TOO_SMALL = -9,
    VSS_ERR_NOT_IMPLEMENTED = -10,
    VSS_ERR_SECRET_TOO_LARGE = -11,
    VSS_ERR_DUPLICATE_SHARE = -12,
    VSS_ERR_INCONSISTENT_SHARES = -13,
    VSS_ERR_GROUP_ELEMENT_INVALID = -14,
    VSS_ERR_EXCEEDS_MODULUS = -15,
    VSS_ERR_NO_VALID_GENERATOR = -16
} VSSError;

/* ── VSS Scheme Type Enumeration ──────────────────────────── */
typedef enum {
    VSS_SCHEME_SHAMIR = 0,
    VSS_SCHEME_FELDMAN = 1,
    VSS_SCHEME_PEDERSEN = 2,
    VSS_SCHEME_PVSS = 3,
    VSS_SCHEME_PROACTIVE = 4,
    VSS_SCHEME_AVSS = 5
} VSSSchemeType;

/* ── Forward declarations ─────────────────────────────────── */
typedef struct GFElement       GFElement;
typedef struct GFPolynomial    GFPolynomial;
typedef struct ShamirShare     ShamirShare;
typedef struct ShamirScheme    ShamirScheme;
typedef struct FeldmanParams   FeldmanParams;
typedef struct FeldmanShare    FeldmanShare;
typedef struct FeldmanCommit   FeldmanCommit;
typedef struct FeldmanScheme   FeldmanScheme;
typedef struct PedersenParams  PedersenParams;
typedef struct PedersenShare   PedersenShare;
typedef struct PedersenCommit  PedersenCommit;
typedef struct PedersenScheme  PedersenScheme;
typedef struct VSSReconstruction VSSReconstruction;

/* ── Finite Field Element GF(p) ───────────────────────────── */
struct GFElement {
    uint64_t value;
    uint64_t p;
};

/* ── Polynomial over GF(p) ─────────────────────────────────── */
struct GFPolynomial {
    uint64_t* coeffs;
    int       degree;
    int       capacity;
    uint64_t  p;
};

/* ── Shamir Secret Sharing (1979) ──────────────────────────── */
struct ShamirShare {
    uint64_t x;
    uint64_t y;
    uint64_t p;
};

struct ShamirScheme {
    int       threshold;
    int       n_parties;
    uint64_t  p;
    GFPolynomial* secret_poly;
};

/* ── Feldman VSS (1987) ───────────────────────────────────── */
struct FeldmanParams {
    uint64_t  p;
    uint64_t  q;
    uint64_t  g;
};

struct FeldmanShare {
    uint64_t  x;
    uint64_t  y;
};

struct FeldmanCommit {
    uint64_t* commits;
    int       t;
    FeldmanParams params;
};

struct FeldmanScheme {
    int          threshold;
    int          n_parties;
    FeldmanParams params;
    GFPolynomial* secret_poly;
    FeldmanCommit commitment;
    FeldmanShare* shares;
    int          share_count;
};

/* ── Pedersen VSS (1991) ──────────────────────────────────── */
struct PedersenParams {
    uint64_t  p;
    uint64_t  q;
    uint64_t  g;
    uint64_t  h;
};

struct PedersenShare {
    uint64_t  x;
    uint64_t  s_i;
    uint64_t  r_i;
};

struct PedersenCommit {
    uint64_t* commits;
    int       t;
    PedersenParams params;
};

struct PedersenScheme {
    int             threshold;
    int             n_parties;
    PedersenParams  params;
    GFPolynomial*   secret_poly;
    GFPolynomial*   random_poly;
    PedersenCommit  commitment;
    PedersenShare*  shares;
    int             share_count;
};

/* ── VSS Reconstruction Result ─────────────────────────────── */
struct VSSReconstruction {
    uint64_t  secret;
    int       shares_used;
    uint64_t* share_indices;
    int       success;
    char      error_msg[256];
};

/* ── Participant identity ──────────────────────────────────── */
typedef struct {
    int       id;
    uint64_t  public_key;
    uint64_t  verification_key;
} VSSParticipant;

/* ── Distributed Key Generation result ─────────────────────── */
typedef struct {
    uint64_t  public_key;
    uint64_t* private_shares;
    int       t;
    int       n;
    uint64_t  p;
    uint64_t  q;
    uint64_t  g;
} DKGResult;

/* ── VSS Session ───────────────────────────────────────────── */
typedef struct {
    VSSSchemeType type;
    int           threshold;
    int           n_parties;
    uint64_t      secret;
    uint64_t      prime;
    void*         scheme_data;
    VSSParticipant* participants;
    int           complaint_count;
    int*          complaints;
} VSSSession;

#endif /* VSS_TYPES_H */
