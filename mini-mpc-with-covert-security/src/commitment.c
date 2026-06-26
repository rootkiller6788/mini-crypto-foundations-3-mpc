/*
 * commitment.c — Hash-Based & Pedersen Commitment Schemes
 *
 * Reference:
 *   Blum, "Coin Flipping by Telephone", CRYPTO 1981
 *   Pedersen, "Non-Interactive and Information-Theoretic Secure
 *     Verifiable Secret Sharing", CRYPTO 1991
 *   NIST FIPS 180-4: Secure Hash Standard (SHA-256)
 */

#include "../include/commitment.h"
#include "../include/secret_sharing.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ═══════════════════════════════════════════════════════════════
 * SHA-256 Implementation (NIST FIPS 180-4)
 *
 * L5 Algorithm: Merkle-Damgård construction with Davies-Meyer
 * compression function using the SHA-256 block cipher.
 *
 * The SHA-256 compression function processes 512-bit message blocks,
 * updating a 256-bit chaining value through 64 rounds.
 * Each round uses message schedule words W_t and round constants K_t.
 * ═══════════════════════════════════════════════════════════════ */

/* Right rotation (circular shift) of a 32-bit word */
static uint32_t rotr32(uint32_t x, int n) {
    return (x >> n) | (x << (32 - n));
}

/* SHA-256 initial hash values (fractional parts of square roots of first 8 primes) */
static const uint32_t SHA256_H0[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

/* SHA-256 round constants (fractional parts of cube roots of first 64 primes) */
static const uint32_t SHA256_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/* SHA-256 logical functions */
#define CH(x,y,z)  (((x) & (y)) ^ (~(x) & (z)))
#define MAJ(x,y,z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define BSIG0(x)   (rotr32(x,  2) ^ rotr32(x, 13) ^ rotr32(x, 22))
#define BSIG1(x)   (rotr32(x,  6) ^ rotr32(x, 11) ^ rotr32(x, 25))
#define SSIG0(x)   (rotr32(x,  7) ^ rotr32(x, 18) ^ ((x) >> 3))
#define SSIG1(x)   (rotr32(x, 17) ^ rotr32(x, 19) ^ ((x) >> 10))

/*
 * SHA-256 compression function.
 * Processes one 512-bit (64-byte) message block.
 *
 * Parameters:
 *   state — 8-word chaining value (updated in-place)
 *   block — 64-byte message block
 */
static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t W[64];
    uint32_t a, b, c, d, e, f, g, h;
    uint32_t T1, T2;

    /* Prepare message schedule W[0..63] */
    for (int t = 0; t < 16; t++) {
        W[t] = ((uint32_t)block[t * 4]     << 24) |
               ((uint32_t)block[t * 4 + 1] << 16) |
               ((uint32_t)block[t * 4 + 2] << 8)  |
               ((uint32_t)block[t * 4 + 3]);
    }
    for (int t = 16; t < 64; t++) {
        W[t] = SSIG1(W[t - 2]) + W[t - 7] + SSIG0(W[t - 15]) + W[t - 16];
    }

    /* Initialize working variables */
    a = state[0]; b = state[1]; c = state[2]; d = state[3];
    e = state[4]; f = state[5]; g = state[6]; h = state[7];

    /* 64 rounds */
    for (int t = 0; t < 64; t++) {
        T1 = h + BSIG1(e) + CH(e, f, g) + SHA256_K[t] + W[t];
        T2 = BSIG0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + T1;
        d = c; c = b; b = a; a = T1 + T2;
    }

    /* Update chaining values */
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

/*
 * SHA-256 hash function — Merkle-Damgård padding and iteration.
 *
 * Padding rule (FIPS 180-4 §5.1.1):
 *   1. Append bit '1' to the message
 *   2. Append k zero bits where k is the smallest non-negative
 *      solution to: (len + 1 + k) ≡ 448 (mod 512)
 *   3. Append 64-bit big-endian representation of original message length
 *
 * Total padded length is a multiple of 512 bits.
 */
void sha256(const uint8_t *data, size_t len, uint8_t hash_out[32]) {
    uint32_t state[8];
    uint8_t block[64];
    size_t block_idx = 0;
    uint64_t bit_len = (uint64_t)len * 8;

    /* Initialize state */
    for (int i = 0; i < 8; i++) state[i] = SHA256_H0[i];

    /* Process full blocks */
    for (size_t i = 0; i < len; i++) {
        block[block_idx++] = data[i];
        if (block_idx == 64) {
            sha256_compress(state, block);
            block_idx = 0;
        }
    }

    /* Padding */
    block[block_idx++] = 0x80;  /* Append bit '1' */
    if (block_idx > 56) {
        /* Not enough room for length; pad this block and start new one */
        while (block_idx < 64) block[block_idx++] = 0;
        sha256_compress(state, block);
        block_idx = 0;
    }
    while (block_idx < 56) block[block_idx++] = 0;

    /* Append 64-bit length in big-endian */
    for (int i = 7; i >= 0; i--) {
        block[56 + i] = (uint8_t)(bit_len & 0xFF);
        bit_len >>= 8;
    }

    sha256_compress(state, block);

    /* Output hash in big-endian */
    for (int i = 0; i < 8; i++) {
        hash_out[i * 4]     = (uint8_t)(state[i] >> 24);
        hash_out[i * 4 + 1] = (uint8_t)(state[i] >> 16);
        hash_out[i * 4 + 2] = (uint8_t)(state[i] >> 8);
        hash_out[i * 4 + 3] = (uint8_t)(state[i]);
    }
}

/* ═══════════════════════════════════════════════════════════════
 * Hash-Based Commitments (L1 Definition, L5 Algorithm)
 *
 * Construct: Commit(v, r) = SHA-256(v || r)
 *
 * L4 Theorem: Under the random oracle model, SHA-256(v||r) is:
 *   - Computationally hiding: given c, an adversary cannot distinguish
 *     between Commit(v0,r) and Commit(v1,r) without trying all r.
 *   - Statistically binding: the probability that Commit(v,r) = Commit(v',r')
 *     for v ≠ v' is at most q^2 / 2^{256} where q is the number of oracle queries,
 *     negligible in practice.
 *
 * In the standard model, collision-resistance of SHA-256 provides
 * computational binding.
 * ═══════════════════════════════════════════════════════════════ */

int commit_hash_create(const uint8_t *value, int value_len,
                       const uint8_t randomness[COMMIT_SEED_BYTES],
                       uint8_t commitment_out[COMMIT_HASH_BYTES]) {
    if (!value || value_len < 0 || !randomness || !commitment_out) return -1;

    /* Concatenate value || randomness */
    size_t total_len = (size_t)value_len + COMMIT_SEED_BYTES;
    uint8_t *buf = (uint8_t *)malloc(total_len);
    if (!buf) return -1;

    memcpy(buf, value, (size_t)value_len);
    memcpy(buf + value_len, randomness, COMMIT_SEED_BYTES);

    sha256(buf, total_len, commitment_out);
    free(buf);
    return 0;
}

int commit_hash_verify(const uint8_t *value, int value_len,
                       const uint8_t randomness[COMMIT_SEED_BYTES],
                       const uint8_t commitment[COMMIT_HASH_BYTES]) {
    if (!value || value_len < 0 || !randomness || !commitment) return 0;

    uint8_t recomputed[COMMIT_HASH_BYTES];
    if (commit_hash_create(value, value_len, randomness, recomputed) != 0)
        return 0;

    /* Constant-time comparison to avoid timing side-channels */
    uint8_t diff = 0;
    for (int i = 0; i < COMMIT_HASH_BYTES; i++) {
        diff |= recomputed[i] ^ commitment[i];
    }
    return (diff == 0) ? 1 : 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Pedersen Commitments (L1 Definition, L5 Algorithm)
 *
 * Construct: Commit(v, r) = g^v * h^r mod p
 *
 * L4 Theorem (Pedersen, 1991):
 *   - Perfectly hiding: for any commitment c and any value v, there
 *     exists a unique r such that c = g^v * h^r. The distribution
 *     of c is uniform over the subgroup regardless of v.
 *   - Computationally binding under the discrete logarithm assumption:
 *     breaking binding means finding (v,r) ≠ (v',r') with
 *     g^v * h^r = g^{v'} * h^{r'} mod p, which implies
 *     g^{v-v'} = h^{r'-r}. If log_g(h) were known, this would break DLOG.
 *
 * For the toy demonstration, we use a small prime group where
 * the discrete log is tractable but serves to illustrate the protocol.
 * ═══════════════════════════════════════════════════════════════ */

int commit_pedersen_create(long long value, long long randomness,
                            long long p, long long g, long long h,
                            long long *commitment_out) {
    if (!commitment_out) return -1;
    if (p <= 1 || g <= 0 || h <= 0) return -1;

    /* Ensure v, r are in [0, p-1] */
    value %= p; if (value < 0) value += p;
    randomness %= p; if (randomness < 0) randomness += p;

    long long gv = gf_pow(g, value, p);
    long long hr = gf_pow(h, randomness, p);
    *commitment_out = (gv * hr) % p;

    return 0;
}

int commit_pedersen_verify(long long value, long long randomness,
                            long long p, long long g, long long h,
                            long long claimed_commitment) {
    long long recomputed;
    if (commit_pedersen_create(value, randomness, p, g, h, &recomputed) != 0)
        return 0;

    return (recomputed == claimed_commitment) ? 1 : 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Commitment Batch for Cut-and-Choose (L5 Algorithm)
 *
 * In covert-secure MPC, the garbler commits to all C garbled circuits
 * before the evaluator reveals which subset to check. This prevents
 * the garbler from adaptively cheating: if a circuit is checked,
 * the commitment ensures the garbler can't substitute a correct one;
 * if a circuit is evaluated, the hiding property ensures the evaluator
 * learns nothing beyond the function output.
 * ═══════════════════════════════════════════════════════════════ */

int commit_batch_create(const uint8_t **values, const int *value_lens, int n,
                         CommitBatch *batch_out) {
    if (!values || !value_lens || n <= 0 || !batch_out) return -1;

    batch_out->n_commitments = n;
    batch_out->hash_bytes = COMMIT_HASH_BYTES;

    size_t total_commit_bytes = (size_t)n * COMMIT_HASH_BYTES;
    size_t total_rand_bytes   = (size_t)n * COMMIT_SEED_BYTES;

    batch_out->commitments = (uint8_t *)calloc(total_commit_bytes, 1);
    batch_out->randomness  = (uint8_t *)calloc(total_rand_bytes, 1);

    if (!batch_out->commitments || !batch_out->randomness) {
        free(batch_out->commitments);
        free(batch_out->randomness);
        batch_out->commitments = NULL;
        batch_out->randomness = NULL;
        return -1;
    }

    /* Generate random seeds for each commitment */
    for (int i = 0; i < n; i++) {
        uint8_t *rand_i = batch_out->randomness + (size_t)i * COMMIT_SEED_BYTES;
        for (int j = 0; j < COMMIT_SEED_BYTES; j++) {
            rand_i[j] = (uint8_t)(rand() & 0xFF);
        }
    }

    /* Create commitments */
    for (int i = 0; i < n; i++) {
        uint8_t *commit_i = batch_out->commitments + (size_t)i * COMMIT_HASH_BYTES;
        const uint8_t *rand_i = batch_out->randomness + (size_t)i * COMMIT_SEED_BYTES;
        commit_hash_create(values[i], value_lens[i], rand_i, commit_i);
    }

    return 0;
}

int commit_batch_verify_one(const CommitBatch *batch, int index,
                             const uint8_t *value, int value_len) {
    if (!batch || index < 0 || index >= batch->n_commitments || !value)
        return 0;

    const uint8_t *commit_i = batch->commitments + (size_t)index * COMMIT_HASH_BYTES;
    const uint8_t *rand_i   = batch->randomness  + (size_t)index * COMMIT_SEED_BYTES;

    return commit_hash_verify(value, value_len, rand_i, commit_i);
}

void commit_batch_free(CommitBatch *batch) {
    if (!batch) return;
    free(batch->commitments);
    free(batch->randomness);
    batch->commitments = NULL;
    batch->randomness = NULL;
    batch->n_commitments = 0;
}

/* ═══════════════════════════════════════════════════════════════
 * Cut-and-Choose Commitment Phase (L5 Algorithm)
 *
 * This implements the full commitment phase of the Lindell-Pinkas
 * cut-and-choose protocol for covert-secure 2PC:
 *
 * 1. Garbler generates C garbled circuits
 * 2. Garbler commits to all C circuits: commit_i = SHA-256(circuit_i || r_i)
 * 3. Garbler sends {commit_1, ..., commit_C} to the evaluator
 * 4. Evaluator randomly selects k indices to check
 * 5. Garbler opens commitments for checked indices; evaluator verifies
 * 6. Parties evaluate the remaining C-k circuits with majority vote
 *
 * This commitment-before-challenge pattern is the core of
 * cut-and-choose security and traces back to Blum's coin-flipping
 * protocol (CRYPTO 1981).
 * ═══════════════════════════════════════════════════════════════ */

int commit_cut_and_choose(const uint8_t **circuit_data,
                           const int *circuit_lens, int n_circuits,
                           CommitBatch *batch_out) {
    return commit_batch_create(circuit_data, circuit_lens,
                                n_circuits, batch_out);
}

/*
 * Select a random subset of k indices from [0, n_total-1].
 *
 * Uses the Fisher-Yates shuffle (also called Knuth shuffle):
 *   1. Fill array with 0..n-1
 *   2. For i from 0 to k-1, swap array[i] with array[random(i..n-1)]
 *   3. Return first k elements
 *
 * L5 Algorithm: Fisher-Yates (Fisher & Yates, 1938; Knuth, TAOCP Vol.2).
 *
 * This ensures uniform random selection without replacement,
 * essential for the statistical soundness of cut-and-choose.
 */
int commit_select_check_indices(int n_total, int k_check, int *indices_out) {
    if (n_total <= 0 || k_check <= 0 || k_check > n_total || !indices_out)
        return -1;

    /* Initialize with 0..n_total-1 */
    int *all = (int *)malloc((size_t)n_total * sizeof(int));
    if (!all) return -1;

    for (int i = 0; i < n_total; i++) all[i] = i;

    /* Fisher-Yates shuffle for first k_check positions */
    for (int i = 0; i < k_check; i++) {
        int j = i + (rand() % (n_total - i));
        int tmp = all[i];
        all[i] = all[j];
        all[j] = tmp;
        indices_out[i] = all[i];
    }

    free(all);
    return 0;
}

int commit_verify_checked(const CommitBatch *batch,
                           const int *check_indices, int n_check,
                           const uint8_t **circuit_data,
                           const int *circuit_lens) {
    if (!batch || !check_indices || n_check <= 0 || !circuit_data || !circuit_lens)
        return 0;

    for (int i = 0; i < n_check; i++) {
        int idx = check_indices[i];
        if (!commit_batch_verify_one(batch, idx, circuit_data[i], circuit_lens[i]))
            return 0;  /* cheating detected */
    }

    return 1;  /* all checked commitments verified */
}

/* ═══════════════════════════════════════════════════════════════
 * Utilities
 * ═══════════════════════════════════════════════════════════════ */

void commit_print_hash(const uint8_t hash[COMMIT_HASH_BYTES]) {
    if (!hash) { printf("(null)\n"); return; }
    for (int i = 0; i < 8; i++) {  /* print first 8 bytes */
        printf("%02x", hash[i]);
    }
    printf("...");
    for (int i = 24; i < 32; i++) {  /* print last 8 bytes */
        printf("%02x", hash[i]);
    }
    printf("\n");
}

void commit_print_batch(const CommitBatch *batch) {
    if (!batch) { printf("(null batch)\n"); return; }
    printf("Commitment Batch: %d commitments, %d bytes each\n",
           batch->n_commitments, batch->hash_bytes);
    for (int i = 0; i < batch->n_commitments && i < 5; i++) {
        printf("  [%d]: ", i);
        commit_print_hash(batch->commitments + (size_t)i * batch->hash_bytes);
    }
    if (batch->n_commitments > 5)
        printf("  ... and %d more\n", batch->n_commitments - 5);
}
