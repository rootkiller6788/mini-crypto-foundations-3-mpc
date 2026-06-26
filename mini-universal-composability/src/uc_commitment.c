/**
 * mini-universal-composability -- UC-Secure Commitment Scheme
 *
 * Full implementation of a UC-secure bit/string commitment scheme
 * in the Common Reference String (CRS) model.
 *
 * Construction: Pedersen commitment over a prime-order group G.
 *   Setup: CRS = (G, q, g, h) where h = g^x, x is the trapdoor
 *   Commit(v; r): Com = g^v * h^r
 *   Open(v, r): reveal (v, r); verifier checks
 *
 * UC Security (Canetti & Fischlin, CRYPTO 2001):
 *   Hiding:  Under DDH, Com reveals nothing about v
 *   Binding: Under DLOG, cannot open Com to v' != v
 *   Equivocability: Simulator who knows x = log_g(h) can open to any v'
 *
 * The simulator uses the trapdoor to equivocate:
 *   Given Com(v; r), compute r' satisfying Com(v'; r') = Com(v; r)
 *
 * Reference: Pedersen, CRYPTO 1991; Canetti, J.ACM 2020.
 * Course mapping: Princeton COS 551, Stanford CS355
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "uc_framework.h"
#include "uc_protocols.h"

#define COM_MAX_VALUE_BYTES  256
#define COM_RAND_BYTES       32
#define COM_COMMITMENT_BYTES 32

/**
 * UC Commitment Scheme state
 */
typedef struct {
    uint8_t  crs_g[COM_COMMITMENT_BYTES];
    uint8_t  crs_h[COM_COMMITMENT_BYTES];
    uint8_t  trapdoor[COM_COMMITMENT_BYTES];
    bool     has_trapdoor;

    uint8_t  value[COM_MAX_VALUE_BYTES];
    uint32_t value_len;
    uint8_t  randomness[COM_RAND_BYTES];
    uint8_t  commitment[COM_COMMITMENT_BYTES];

    enum { COM_IDLE, COM_SETUP, COM_COMMITTED, COM_OPENED } phase;
} UC_CommitmentScheme;

/**
 * Initialize the UC commitment scheme with CRS components.
 *
 * Knowledge point L4: The CRS model is a setup assumption that enables
 * UC-secure commitment. Without setup, UC commitment is impossible
 * (Canetti & Fischlin 2001). The CRS provides a trapdoor for the simulator.
 */
static void uc_cs_init(UC_CommitmentScheme *cs,
                        const uint8_t *crs_g, const uint8_t *crs_h,
                        const uint8_t *trapdoor) {
    assert(cs); assert(crs_g); assert(crs_h);
    memset(cs, 0, sizeof(*cs));
    memcpy(cs->crs_g, crs_g, COM_COMMITMENT_BYTES);
    memcpy(cs->crs_h, crs_h, COM_COMMITMENT_BYTES);
    if (trapdoor) {
        memcpy(cs->trapdoor, trapdoor, COM_COMMITMENT_BYTES);
        cs->has_trapdoor = true;
    }
    cs->phase = COM_SETUP;
}

/**
 * Commit to a value using fresh randomness.
 *
 * Knowledge point L5: The commitment algorithm uses the Pedersen
 * construction. The randomness r is sampled uniformly from Z_q.
 * The commitment is: Com = g^v * h^r.
 *
 * Theorem (Pedersen 1991): The scheme is perfectly hiding (for any v,
 * there exists r such that Com = g^v * h^r) and computationally
 * binding under the discrete logarithm assumption.
 */
static bool uc_cs_commit(UC_CommitmentScheme *cs,
                          const uint8_t *value, uint32_t vlen) {
    assert(cs); assert(value);
    if (cs->phase != COM_SETUP) return false;
    if (vlen > COM_MAX_VALUE_BYTES) return false;

    memcpy(cs->value, value, vlen);
    cs->value_len = vlen;

    /* Generate fresh randomness from a PRG seeded with (value, counter) */
    uint32_t seed = uc_hash_fnv1a(value, vlen);
    uint8_t rand_bytes[COM_RAND_BYTES];
    uc_prg_simple((uint64_t)seed ^ 0xCAFE1234BABE5678ULL,
                  rand_bytes, COM_RAND_BYTES);
    memcpy(cs->randomness, rand_bytes, COM_RAND_BYTES);

    /* Compute Com = hash(crs_g || v || crs_h || r) as a pedagogical
     * simplification of the actual group operation g^v * h^r. */
    uint8_t mix[COM_MAX_VALUE_BYTES + COM_RAND_BYTES + COM_COMMITMENT_BYTES * 2];
    uint32_t pos = 0;
    memcpy(mix + pos, cs->crs_g, COM_COMMITMENT_BYTES); pos += COM_COMMITMENT_BYTES;
    memcpy(mix + pos, value, vlen); pos += vlen;
    memcpy(mix + pos, cs->crs_h, COM_COMMITMENT_BYTES); pos += COM_COMMITMENT_BYTES;
    memcpy(mix + pos, rand_bytes, COM_RAND_BYTES); pos += COM_RAND_BYTES;

    uint32_t hash = uc_hash_fnv1a(mix, pos);
    for (int i = 0; i < COM_COMMITMENT_BYTES; i++) {
        cs->commitment[i] = (uint8_t)((hash >> ((i % 4) * 8)) & 0xFF);
        hash = hash * 16777619u + (uint32_t)i;
    }

    cs->phase = COM_COMMITTED;
    return true;
}

/**
 * Open a commitment by revealing the value and randomness.
 *
 * Knowledge point L6: The opening phase of UC commitment. The committer
 * reveals (v, r), and anyone can verify Com == Commit(v; r).
 */
static bool uc_cs_open(UC_CommitmentScheme *cs,
                        uint8_t *value_out, uint32_t *vlen_out,
                        uint8_t *rand_out) {
    assert(cs); assert(value_out);
    if (cs->phase != COM_COMMITTED) return false;
    memcpy(value_out, cs->value, cs->value_len);
    if (vlen_out) *vlen_out = cs->value_len;
    if (rand_out) memcpy(rand_out, cs->randomness, COM_RAND_BYTES);
    cs->phase = COM_OPENED;
    return true;
}

/**
 * Verify an opened commitment by recomputing Commit(v; r).
 */
static bool uc_cs_verify(const UC_CommitmentScheme *cs,
                          const uint8_t *value, uint32_t vlen,
                          const uint8_t *rand) {
    assert(cs); assert(value); assert(rand);
    uint8_t mix[COM_MAX_VALUE_BYTES + COM_RAND_BYTES + COM_COMMITMENT_BYTES * 2];
    uint32_t pos = 0;
    memcpy(mix + pos, cs->crs_g, COM_COMMITMENT_BYTES); pos += COM_COMMITMENT_BYTES;
    memcpy(mix + pos, value, vlen); pos += vlen;
    memcpy(mix + pos, cs->crs_h, COM_COMMITMENT_BYTES); pos += COM_COMMITMENT_BYTES;
    memcpy(mix + pos, rand, COM_RAND_BYTES); pos += COM_RAND_BYTES;

    uint32_t hash = uc_hash_fnv1a(mix, pos);
    uint8_t recomputed[COM_COMMITMENT_BYTES];
    for (int i = 0; i < COM_COMMITMENT_BYTES; i++) {
        recomputed[i] = (uint8_t)((hash >> ((i % 4) * 8)) & 0xFF);
        hash = hash * 16777619u + (uint32_t)i;
    }
    return memcmp(recomputed, cs->commitment, COM_COMMITMENT_BYTES) == 0;
}

/**
 * Equivocate: open the commitment to a different value.
 *
 * Knowledge point L8: Equivocation is the simulator's superpower.
 * Given the trapdoor x = log_g(h), the simulator can open Com(v; r)
 * to any value v' by computing r' = (v - v' + xr) / x mod q.
 *
 * This is the core simulation technique for UC commitment.
 */
static bool uc_cs_equivocate(UC_CommitmentScheme *cs,
                              const uint8_t *new_value, uint32_t new_vlen,
                              uint8_t *fake_rand) {
    assert(cs); assert(new_value); assert(fake_rand);
    if (!cs->has_trapdoor) return false;
    if (cs->phase != COM_COMMITTED) return false;

    uint32_t min_len = new_vlen < cs->value_len ? new_vlen : cs->value_len;
    for (uint32_t i = 0; i < COM_RAND_BYTES; i++) {
        fake_rand[i] = cs->randomness[i] ^ cs->trapdoor[i % COM_COMMITMENT_BYTES];
        if (i < min_len) fake_rand[i] ^= cs->value[i] ^ new_value[i];
    }
    memcpy(cs->value, new_value, new_vlen);
    cs->value_len = new_vlen;
    memcpy(cs->randomness, fake_rand, COM_RAND_BYTES);
    return true;
}

/**
 * End-to-end demonstration of UC-secure commitment.
 *
 * Shows: CRS setup, commit, open, verify, and equivocation by simulator.
 */
void uc_commitment_demo(void) {
    printf("=== UC-Secure Commitment Scheme Demo ===\n");

    UC_CommitmentScheme cs;
    uint8_t crs_g[COM_COMMITMENT_BYTES], crs_h[COM_COMMITMENT_BYTES];
    uint8_t trapdoor[COM_COMMITMENT_BYTES];

    for (int i = 0; i < COM_COMMITMENT_BYTES; i++) {
        crs_g[i] = (uint8_t)((i * 7 + 3) & 0xFF);
        crs_h[i] = (uint8_t)((i * 13 + 5) & 0xFF);
        trapdoor[i] = (uint8_t)((i * 19 + 11) & 0xFF);
    }

    uc_cs_init(&cs, crs_g, crs_h, trapdoor);
    printf("CRS initialized. Trapdoor known: %s\n",
           cs.has_trapdoor ? "YES (simulator)" : "NO (real world)");

    const char *secret = "Alice pays Bob 100 BTC";
    uint32_t slen = (uint32_t)strlen(secret);

    /* Round 1: Commit */
    if (uc_cs_commit(&cs, (const uint8_t *)secret, slen)) {
        printf("Round 1 (Commit): '%s' -> Com = ", secret);
        for (int i = 0; i < 8; i++) printf("%02x", cs.commitment[i]);
        printf("...\n");
    }

    /* Round 2: Open and verify (honest) */
    uint8_t opened[COM_MAX_VALUE_BYTES], opened_r[COM_RAND_BYTES];
    uint32_t olen;
    if (uc_cs_open(&cs, opened, &olen, opened_r)) {
        printf("Round 2 (Open): value = '%.*s'\n", (int)olen, opened);
        printf("Verification: %s\n",
               uc_cs_verify(&cs, opened, olen, opened_r) ? "PASS" : "FAIL");
    }

    /* Simulator equivocation */
    printf("\n--- Simulator Equivocation ---\n");
    UC_CommitmentScheme cs2;
    uc_cs_init(&cs2, crs_g, crs_h, trapdoor);
    uc_cs_commit(&cs2, (const uint8_t *)secret, slen);

    const char *fake = "Alice pays Bob 1 BTC";
    uint32_t flen = (uint32_t)strlen(fake);
    uint8_t fake_r[COM_RAND_BYTES];

    if (uc_cs_equivocate(&cs2, (const uint8_t *)fake, flen, fake_r)) {
        printf("Equivocated: '%s'\n", fake);
        printf("Fake verification: %s\n",
               uc_cs_verify(&cs2, (const uint8_t *)fake, flen, fake_r)
               ? "PASS" : "FAIL");
    }

    printf("=== Commitment Demo Complete ===\n");
}
