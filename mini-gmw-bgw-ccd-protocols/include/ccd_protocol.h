/*
 * ccd_protocol.h — CCD Protocol: Commit-Commit-Decommit Compiler
 *
 * The CCD approach transforms any semi-honest MPC protocol into a
 * maliciously secure one using commitments, zero-knowledge proofs,
 * and cut-and-choose compilation.
 *
 * L1 Definitions:
 *   - Commitment scheme: Com(m, r) binds the committer to message m
 *     while hiding m from the verifier. Properties: hiding + binding.
 *   - Σ-Protocol: 3-move honest-verifier zero-knowledge proof.
 *   - Cut-and-choose: run s copies, check c, evaluate remainder.
 *   - Beaver triple: (a, b, c) with c = a·b for preprocessing MPC.
 *
 * L2 Core Concepts:
 *   - Commit-and-Prove: commit to inputs/coins, ZK-prove each step
 *   - Online/Offline Decomposition: precompute triples offline,
 *     then online phase uses only cheap operations
 *
 * L8 Advanced Topics:
 *   - SPDZ-style preprocessing with information-theoretic MACs
 *   - Cut-and-choose security analysis (cheating probability)
 *
 * Reference:
 *   Canetti, Lindell, Ostrovsky, Sahai (STOC 2002)
 *   Damgård, Pastro, Smart, Zakarias (CRYPTO 2012)
 *   Lindell & Pinkas (EUROCRYPT 2007)
 *   Beaver (CRYPTO 1991)
 */

#ifndef CCD_PROTOCOL_H
#define CCD_PROTOCOL_H

#include "mpc_common.h"
#include <stdint.h>

/* ── Commitment Types ────────────────────────────────────── */

typedef struct {
    uint64_t value;          /* committed value (in GF(p)) */
    uint64_t randomness;     /* blinding factor */
} CCDCommitmentInput;

typedef struct {
    uint64_t commitment_blob; /* Com = H(value, randomness) */
    int      is_open;         /* whether opened */
} CCDCommitment;

/* Pedersen commitment: Com(m,r) = g^m · h^r mod p */
#define CCD_BASE_G  3ULL
#define CCD_BASE_H  7ULL

typedef struct {
    FieldElem commitment;  /* g^m · h^r mod p */
    FieldElem randomness;  /* r */
} CCDeedersenCommitment;

/* ── Σ-Protocol (ZK Proof) ────────────────────────────────── */

typedef struct {
    FieldElem witness;       /* secret value being proved */
    FieldElem randomness;    /* randomness for commitment */
} CCDWitness;

typedef struct {
    FieldElem witness;       /* secret value */
    FieldElem announcement;  /* a = g^t mod p */
    FieldElem challenge;     /* e (from verifier) */
    FieldElem response;      /* z = t + e·w mod (p-1) */
} CCDSigmaProof;

/* ── Cut-and-Choose Compiler ─────────────────────────────── */

typedef struct {
    int     num_copies;       /* s = total number of copies */
    int     num_check;        /* c = number to check */
    int*    check_indices;    /* which copies to verify */
    int*    eval_indices;     /* which copies to use for output */
    double  cheating_prob;    /* upper bound on adversarial success */
    void**  copy_states;      /* opaque pointers to each copy's state */
} CCDCutAndChoose;

/* ── Commit-and-Prove Compiler ────────────────────────────── */

typedef struct {
    MPCSecurityParams   params;
    int                 num_rounds;
    CCDCommitment*      input_commitments;
    CCDSigmaProof*      round_proofs;
    CCDeedersenCommitment* pedersen_coms;
    int                 n_inputs_committed;
    int                 n_rounds_proven;
    char*               protocol_name;
} CCDCompileProtocol;

/* ── Beaver Triple Preprocessing ─────────────────────────── */

typedef struct {
    FieldElem a;
    FieldElem b;
    FieldElem c;  /* c = a · b */
} CCDBeaverTriple;

typedef struct {
    int                 n_triples;
    CCDBeaverTriple*    triples;
    FieldElem*          mac_keys;
    int                 n_mac_keys;
} CCDOfflinePreprocessing;

/* ── Sealed-Bid Auction (L7 Application) ─────────────────── */

typedef struct {
    int            bidder_id;
    FieldElem      bid;
    int            is_committed;
    CCDCommitment  commitment;
} CCDBidder;

typedef struct {
    int              n_bidders;
    CCDBidder*       bidders;
    FieldElem        winning_bid;
    int              winner_id;
    int              auction_complete;
} CCDSealedBidAuction;

/* ── Private Set (L7 Application) ────────────────────────── */

typedef struct {
    FieldElem* elements;
    int        size;
    FieldElem* coeffs;
    int        degree;
} CCDPrivateSet;

/* ── Commitment API ──────────────────────────────────────── */

CCDCommitment ccd_commit(FieldElem value, uint64_t randomness);
int ccd_open_verify(const CCDCommitment* com, FieldElem value, uint64_t randomness);

CCDeedersenCommitment ccd_pedersen_commit(FieldElem message, FieldElem randomness);
int ccd_pedersen_verify(const CCDeedersenCommitment* pc, FieldElem message, FieldElem randomness);

/* ── Σ-Protocol API ──────────────────────────────────────── */

CCDSigmaProof ccd_sigma_prove_announce(FieldElem witness);
void ccd_sigma_prove_respond(CCDSigmaProof* proof, FieldElem challenge);
int ccd_sigma_verify(const CCDSigmaProof* proof, FieldElem public_commitment);

/* ── Cut-and-Choose API ──────────────────────────────────── */

CCDCutAndChoose* ccd_cut_and_choose_init(int stat_security);
void ccd_cut_and_choose_free(CCDCutAndChoose* cc);
void ccd_cut_and_choose_print(const CCDCutAndChoose* cc);

/* ── Compiler API ────────────────────────────────────────── */

CCDCompileProtocol* ccd_compiler_init(const MPCSecurityParams* params, int num_rounds);
void ccd_compiler_free(CCDCompileProtocol* cp);
CCDCommitment ccd_compiler_commit_input(CCDCompileProtocol* cp, int party_id, FieldElem input);
int ccd_compiler_verify_input(const CCDCompileProtocol* cp, int party_id,
                               FieldElem claimed_input, uint64_t randomness);
CCDSigmaProof ccd_compiler_prove_round(CCDCompileProtocol* cp, int party_id, int round, FieldElem witness);
int ccd_compiler_verify_round(const CCDCompileProtocol* cp, int party_id, int round, FieldElem public_value);
void ccd_compiler_print_summary(const CCDCompileProtocol* cp);

/* ── Beaver Triple API ───────────────────────────────────── */

CCDBeaverTriple ccd_beaver_triple_generate(void);
CCDOfflinePreprocessing* ccd_preprocessing_create(int n_triples);
void ccd_preprocessing_free(CCDOfflinePreprocessing* pp);
void ccd_beaver_multiply(const CCDBeaverTriple* triple,
                          FieldElem share_x, FieldElem share_y,
                          FieldElem* share_result);

/* ── Auction API (L7) ────────────────────────────────────── */

CCDSealedBidAuction* ccd_auction_create(int n_bidders);
void ccd_auction_free(CCDSealedBidAuction* auction);
int ccd_auction_commit_bid(CCDSealedBidAuction* auction, int bidder_id, FieldElem bid);
int ccd_auction_resolve(CCDSealedBidAuction* auction);
void ccd_auction_print(const CCDSealedBidAuction* auction);

/* ── PSI API (L7) ────────────────────────────────────────── */

CCDPrivateSet* ccd_private_set_create(const FieldElem* elems, int size);
FieldElem ccd_private_set_evaluate(const CCDPrivateSet* ps, FieldElem b);
void ccd_private_set_free(CCDPrivateSet* ps);
int ccd_psi_compute_intersection_size(const FieldElem* set_a, int size_a,
                                       const FieldElem* set_b, int size_b);

/* ── Protocol Comparison (L2) ────────────────────────────── */

void ccd_compare_protocols(int n_parties, int threshold,
                            int n_and_gates, int n_mult_gates);

#endif /* CCD_PROTOCOL_H */
