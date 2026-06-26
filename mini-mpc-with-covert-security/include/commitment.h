/*
 * commitment.h — Cryptographic Commitment Schemes for Covert-Secure MPC
 *
 * L1 Definitions:
 *   - Commitment Scheme: a two-phase protocol (Commit, Decommit/Open) between
 *     a committer and a receiver. The committer picks a value v and produces
 *     a commitment c = Commit(v, r) using randomness r. Later, the committer
 *     reveals (v, r) and the receiver checks that c = Commit(v, r).
 *   - Hiding Property: the commitment reveals no information about v.
 *     Perfectly hiding: even unbounded adversary learns nothing.
 *     Computationally hiding: only against poly-time adversary.
 *   - Binding Property: the committer cannot change their mind.
 *     Perfectly binding: even unbounded committer cannot find (v',r')≠(v,r)
 *       with Commit(v',r') = Commit(v,r).
 *     Computationally binding: only against poly-time committer.
 *
 * L2 Core Concepts:
 *   - Hash-based commitment (computationally hiding, statistically binding):
 *     Commit(v, r) = H(v || r) where H is a collision-resistant hash.
 *   - Pedersen commitment (perfectly hiding, computationally binding):
 *     Commit(v, r) = g^v * h^r in a group where discrete log is hard.
 *   - Commitment plays a central role in covert security: during cut-and-choose,
 *     the garbler commits to all C circuits before the evaluator reveals which
 *     ones to open. Binding ensures the garbler cannot adaptively cheat;
 *     hiding ensures the evaluator learns nothing about unchecked circuits.
 *
 * L3 Mathematical Structures:
 *   - SHA-256 compression (Merkle-Damgård construction)
 *   - Discrete logarithm in prime-order subgroups
 *   - Random oracle model for hash-based commitments
 *
 * L4 Fundamental Theorems:
 *   - No scheme can be both perfectly hiding AND perfectly binding.
 *     (Trivial information-theoretic argument: if c uniquely determines v,
 *      then unbounded receiver can find it; if not, committer can find collision.)
 *   - Pedersen commitment is perfectly hiding and computationally binding
 *     under the discrete logarithm assumption.
 *
 * L5 Algorithms:
 *   - SHA-256 (NIST FIPS 180-4): 64 rounds, Merkle-Damgård with 512-bit blocks.
 *   - Pedersen commitment in toy group: modular exponentiation.
 *
 * Reference:
 *   Blum, "Coin Flipping by Telephone", CRYPTO 1981
 *   Pedersen, "Non-Interactive and Information-Theoretic Secure Verifiable
 *     Secret Sharing", CRYPTO 1991
 *   Goldreich, "Foundations of Cryptography, Vol. 1", Cambridge 2001
 *
 * Courses: Princeton COS 522, CMU 15-455/855, MIT 6.876, Stanford CS355
 */

#ifndef COMMITMENT_H
#define COMMITMENT_H

#include <stdlib.h>
#include <stdint.h>

#define COMMIT_HASH_BYTES   32
#define COMMIT_SEED_BYTES   32

/* ── Hash-Based Commitment (SHA-256) ───────────────────────────── */

/*
 * Commit to a value v using randomness r.
 * c = SHA-256(v || r)
 *
 * Parameters:
 *   value        — pointer to value bytes
 *   value_len    — length of value in bytes
 *   randomness   — random bytes (COMMIT_SEED_BYTES)
 *   commitment_out— output commitment hash (COMMIT_HASH_BYTES)
 *
 * Returns 0 on success.
 */
int commit_hash_create(const uint8_t *value, int value_len,
                        const uint8_t randomness[COMMIT_SEED_BYTES],
                        uint8_t commitment_out[COMMIT_HASH_BYTES]);

/*
 * Verify a hash-based commitment opening.
 * Recomputes c' = SHA-256(v || r) and checks c' == claimed_commitment.
 *
 * Returns 1 if verified, 0 if mismatch.
 */
int commit_hash_verify(const uint8_t *value, int value_len,
                        const uint8_t randomness[COMMIT_SEED_BYTES],
                        const uint8_t commitment[COMMIT_HASH_BYTES]);

/* ── Pedersen Commitment (Toy Group) ────────────────────────────── */

/*
 * Pedersen commitment in a toy prime-order subgroup.
 *
 * Setup: fix a prime p, subgroup order q, generators g and h.
 *   Commit(v, r) = (g^v * h^r) mod p
 *
 * For demonstration, we use a small prime group where discrete log
 * is tractable; a real implementation would use a 2048-bit group.
 *
 * Parameters:
 *   value        — committed value (integer in [0, q-1])
 *   randomness   — blinding factor (integer in [0, q-1])
 *   p            — modulus
 *   g            — generator 1
 *   h            — generator 2 (must be independent: no one knows log_g(h))
 *   commitment_out— output commitment value mod p
 *
 * Returns 0 on success, -1 on parameter error.
 */
int commit_pedersen_create(long long value, long long randomness,
                            long long p, long long g, long long h,
                            long long *commitment_out);

/*
 * Verify a Pedersen commitment opening.
 * Checks: claimed_commitment == (g^value * h^randomness) mod p
 *
 * Returns 1 if verified, 0 otherwise.
 */
int commit_pedersen_verify(long long value, long long randomness,
                            long long p, long long g, long long h,
                            long long claimed_commitment);

/* ── Commitment Batch (for Cut-and-Choose) ─────────────────────── */

/*
 * Structure for committing to multiple values simultaneously.
 * Used in cut-and-choose: garbler commits to all C garbled circuits
 * before evaluator reveals which ones to open.
 */
typedef struct {
    uint8_t *commitments;       /* C * COMMIT_HASH_BYTES bytes */
    uint8_t *randomness;        /* C * COMMIT_SEED_BYTES bytes */
    int      n_commitments;     /* number of commitments (C) */
    int      hash_bytes;        /* bytes per commitment */
} CommitBatch;

/*
 * Create a batch of hash-based commitments.
 *
 * Parameters:
 *   values       — array of n value pointers
 *   value_lens   — array of n value lengths
 *   n            — number of values to commit
 *   batch_out    — output batch (caller must free)
 *
 * Returns 0 on success.
 */
int commit_batch_create(const uint8_t **values, const int *value_lens, int n,
                         CommitBatch *batch_out);

/*
 * Verify and open a single commitment from the batch.
 *
 * Parameters:
 *   batch        — the commitment batch
 *   index        — which commitment to open (0..n-1)
 *   value        — claimed value
 *   value_len    — length of claimed value
 *
 * Returns 1 if verified, 0 if mismatch.
 */
int commit_batch_verify_one(const CommitBatch *batch, int index,
                             const uint8_t *value, int value_len);

/* Free a commitment batch. */
void commit_batch_free(CommitBatch *batch);

/* ── Cut-and-Choose Commitment Phase ───────────────────────────── */

/*
 * The garbler commits to s garbled circuit descriptions.
 * This is the "Commit" step of the commit-prove-verify cycle.
 *
 * Parameters:
 *   circuit_data — array of s circuit descriptions (for committal)
 *   circuit_lens — lengths of each description
 *   n_circuits   — number of circuits (total C)
 *   batch_out    — commitment batch
 *
 * Returns 0 on success.
 */
int commit_cut_and_choose(const uint8_t **circuit_data,
                           const int *circuit_lens, int n_circuits,
                           CommitBatch *batch_out);

/*
 * Select a random subset of k circuits to check.
 * Uses Fisher-Yates shuffle to select indices without replacement.
 *
 * Parameters:
 *   n_total      — total number of circuits (C)
 *   k_check      — number to check
 *   indices_out  — output array of k indices (caller allocates k ints)
 */
int commit_select_check_indices(int n_total, int k_check, int *indices_out);

/*
 * Verify the selected subset of commitments.
 * The evaluator checks that the opened circuits match the commitments.
 *
 * Parameters:
 *   batch        — commitment batch
 *   check_indices — indices to check
 *   n_check      — number of indices to check
 *   circuit_data — array of opened circuit data for checked indices
 *   circuit_lens — their lengths
 *
 * Returns 1 if all verified, 0 if any mismatch (cheating detected).
 */
int commit_verify_checked(const CommitBatch *batch,
                           const int *check_indices, int n_check,
                           const uint8_t **circuit_data,
                           const int *circuit_lens);

/* ── SHA-256 Implementation ────────────────────────────────────── */

/*
 * Compute SHA-256 hash of arbitrary data.
 * Pure C implementation (NIST FIPS 180-4).
 *
 * Parameters:
 *   data    — input bytes
 *   len     — input length in bytes
 *   hash_out— 32-byte output hash
 */
void sha256(const uint8_t *data, size_t len, uint8_t hash_out[32]);

/* ── Utilities ─────────────────────────────────────────────────── */
void commit_print_hash(const uint8_t hash[COMMIT_HASH_BYTES]);
void commit_print_batch(const CommitBatch *batch);

#endif /* COMMITMENT_H */
