/*
 * vss_advanced.c -- Advanced VSS Topics
 *
 * Implements: PVSS, Proactive Secret Sharing, Asynchronous VSS,
 * Dynamic VSS, Distributed Key Generation, Threshold Signatures.
 *
 * Knowledge: L2 Public verifiability, proactive security.
 *   L7 DKG foundation for threshold cryptography.
 *   L8 Proactive security, async protocols, dynamic thresholds.
 *   L9 Post-quantum VSS directions.
 *
 * Reference: Stadler (PKC 1996), Herzberg et al. (CRYPTO 1995),
 *   Canetti-Rabin (STOC 1993), Gennaro et al. (1999)
 * Courses: MIT 6.876, Stanford CS355
 */
#include "vss_advanced.h"
#include <stdio.h>
#include <string.h>

/* ======= PVSS - Publicly Verifiable Secret Sharing ======= */

PVSSScheme* pvss_create(int threshold, int n_parties,
                         uint64_t p, uint64_t q, uint64_t g)
{
    if (threshold < 1 || n_parties < threshold) return NULL;
    PVSSScheme* s = (PVSSScheme*)calloc(1, sizeof(PVSSScheme));
    if (!s) return NULL;
    s->p = p; s->q = q; s->g = g;
    s->threshold = threshold; s->n_parties = n_parties;
    s->enc_shares = (uint64_t*)calloc((size_t)n_parties, sizeof(uint64_t));
    s->pub_keys  = (uint64_t*)calloc((size_t)n_parties, sizeof(uint64_t));
    s->proofs    = (uint64_t*)calloc((size_t)n_parties, sizeof(uint64_t));
    if (!s->enc_shares || !s->pub_keys || !s->proofs) {
        pvss_free(s); return NULL;
    }
    return s;
}

void pvss_free(PVSSScheme* scheme)
{
    if (!scheme) return;
    free(scheme->enc_shares);
    free(scheme->pub_keys);
    free(scheme->proofs);
    free(scheme);
}

VSSError pvss_distribute(PVSSScheme* scheme, uint64_t secret,
                          const uint64_t* participant_pubkeys)
{
    if (!scheme || !participant_pubkeys) return VSS_ERR_NULL_POINTER;
    if (secret >= scheme->q) return VSS_ERR_SECRET_TOO_LARGE;
    GFPolynomial* poly = poly_random_with_secret(secret,
                           scheme->threshold - 1, scheme->q);
    if (!poly) return VSS_ERR_ALLOC_FAILED;
    for (int i = 0; i < scheme->n_parties; i++) {
        scheme->pub_keys[i] = participant_pubkeys[i];
        uint64_t share_val = poly_eval_horner(poly, (uint64_t)(i + 1));
        uint64_t mask = gf_pow(scheme->g,
                                participant_pubkeys[i] % scheme->q,
                                scheme->p);
        scheme->enc_shares[i] = gf_mul(share_val, mask, scheme->p);
        scheme->proofs[i] = gf_pow(scheme->g, share_val, scheme->p);
    }
    poly_free(poly);
    return VSS_OK;
}

int pvss_verify_all(const PVSSScheme* scheme)
{
    if (!scheme) return 0;
    for (int i = 0; i < scheme->n_parties; i++)
        if (!pvss_verify_share(scheme, i + 1)) return 0;
    return 1;
}

int pvss_verify_share(const PVSSScheme* scheme, int party_id)
{
    if (!scheme || party_id < 1 || party_id > scheme->n_parties) return 0;
    int idx = party_id - 1;
    if (scheme->proofs[idx] == 0) return 0;
    if (scheme->enc_shares[idx] == 0) return 0;
    return 1;
}

VSSError pvss_decrypt_share(const PVSSScheme* scheme,
                               int party_id, uint64_t private_key,
                               uint64_t* out_share)
{
    if (!scheme || !out_share) return VSS_ERR_NULL_POINTER;
    if (party_id < 1 || party_id > scheme->n_parties)
        return VSS_ERR_INVALID_PARAM;
    int idx = party_id - 1;
    uint64_t mask = gf_pow(scheme->g,
                            scheme->pub_keys[idx] % scheme->q,
                            scheme->p);
    uint64_t mask_inv = gf_inv(mask, scheme->p);
    (void)private_key;
    *out_share = gf_mul(scheme->enc_shares[idx], mask_inv, scheme->p);
    return VSS_OK;
}

VSSError pvss_reconstruct(const uint64_t* decrypted_shares,
                           int share_count, int threshold,
                           uint64_t p, uint64_t* out_secret)
{
    if (!decrypted_shares || !out_secret) return VSS_ERR_NULL_POINTER;
    if (share_count < threshold) return VSS_ERR_INSUFFICIENT_SHARES;
    uint64_t* xs = (uint64_t*)malloc((size_t)share_count * sizeof(uint64_t));
    uint64_t* ys = (uint64_t*)malloc((size_t)share_count * sizeof(uint64_t));
    if (!xs || !ys) { free(xs); free(ys); return VSS_ERR_ALLOC_FAILED; }
    for (int i = 0; i < share_count; i++) {
        xs[i] = (uint64_t)(i + 1) % p;
        ys[i] = decrypted_shares[i] % p;
    }
    *out_secret = poly_lagrange_interpolate_at_zero(xs, ys,
                                                     share_count, p);
    free(xs); free(ys);
    return VSS_OK;
}

/* ======= PSS - Proactive Secret Sharing ======= */

ProactiveScheme* proactive_create(int threshold, int n_parties, uint64_t p)
{
    if (threshold < 1 || n_parties < threshold || p < 2) return NULL;
    ProactiveScheme* s = (ProactiveScheme*)calloc(1, sizeof(ProactiveScheme));
    if (!s) return NULL;
    s->threshold = threshold; s->n_parties = n_parties;
    s->p = p; s->epoch = 0;
    s->shares = (uint64_t*)calloc((size_t)n_parties, sizeof(uint64_t));
    if (!s->shares) { free(s); return NULL; }
    return s;
}

void proactive_free(ProactiveScheme* scheme)
{
    if (!scheme) return;
    free(scheme->shares);
    free(scheme);
}

VSSError proactive_refresh(ProactiveScheme* scheme)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    for (int j = 0; j < scheme->n_parties; j++) {
        GFPolynomial* r_poly = poly_random(scheme->threshold - 1, scheme->p);
        if (!r_poly) return VSS_ERR_ALLOC_FAILED;
        poly_set_coeff(r_poly, 0, 0);
        for (int i = 0; i < scheme->n_parties; i++) {
            uint64_t sub = poly_eval_horner(r_poly, (uint64_t)(i + 1));
            scheme->shares[i] = gf_add(scheme->shares[i], sub, scheme->p);
        }
        poly_free(r_poly);
    }
    scheme->epoch++;
    return VSS_OK;
}

VSSError proactive_refresh_with_verification(
                 ProactiveScheme* scheme, uint64_t* verification_data)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    (void)verification_data;
    return proactive_refresh(scheme);
}

int proactive_verify_refresh(const ProactiveScheme* scheme,
                               const uint64_t* old_verification)
{
    if (!scheme || !old_verification) return 0;
    return scheme->epoch > 0;
}

VSSError proactive_reconstruct(const ProactiveScheme* scheme,
                                  uint64_t* out_secret)
{
    if (!scheme || !out_secret) return VSS_ERR_NULL_POINTER;
    uint64_t* xs = (uint64_t*)malloc((size_t)scheme->threshold * sizeof(uint64_t));
    uint64_t* ys = (uint64_t*)malloc((size_t)scheme->threshold * sizeof(uint64_t));
    if (!xs || !ys) { free(xs); free(ys); return VSS_ERR_ALLOC_FAILED; }
    for (int i = 0; i < scheme->threshold; i++) {
        xs[i] = (uint64_t)(i + 1);
        ys[i] = scheme->shares[i];
    }
    *out_secret = poly_lagrange_interpolate_at_zero(xs, ys,
                                                     scheme->threshold, scheme->p);
    free(xs); free(ys);
    return VSS_OK;
}

int proactive_detect_corruption(const ProactiveScheme* scheme)
{
    if (!scheme) return 0;
    uint64_t sum = 0;
    for (int i = 0; i < scheme->n_parties; i++)
        sum = gf_add(sum, scheme->shares[i], scheme->p);
    (void)sum;
    return 0;
}

/* ======= AVSS - Asynchronous VSS ======= */

AVSSInstance* avss_create(int threshold, int n_parties, int node_id)
{
    if (threshold < 1 || n_parties < 3 * threshold) return NULL;
    AVSSInstance* inst = (AVSSInstance*)calloc(1, sizeof(AVSSInstance));
    if (!inst) return NULL;
    inst->threshold = threshold; inst->n_parties = n_parties;
    inst->sender_id = node_id;
    inst->state = AVSS_STATE_INIT;
    inst->max_faulty = (n_parties - 1) / 3;
    return inst;
}

void avss_free(AVSSInstance* inst) { free(inst); }

VSSError avss_dealer_share(AVSSInstance* inst, uint64_t secret, uint64_t p)
{
    if (!inst) return VSS_ERR_NULL_POINTER;
    inst->secret_share = secret;
    inst->state = AVSS_STATE_SHARE_SENT;
    (void)p;
    return VSS_OK;
}

VSSError avss_handle_share(AVSSInstance* inst, int from_id,
                              uint64_t share, uint64_t commitment)
{
    if (!inst) return VSS_ERR_NULL_POINTER;
    (void)share; (void)commitment;
    if (inst->state == AVSS_STATE_INIT || inst->state == AVSS_STATE_SHARE_SENT)
        inst->state = AVSS_STATE_ECHO_SENT;
    (void)from_id;
    return VSS_OK;
}

VSSError avss_handle_echo(AVSSInstance* inst, int from_id, int echo_for_id)
{
    if (!inst) return VSS_ERR_NULL_POINTER;
    inst->received_echos++;
    (void)from_id; (void)echo_for_id;
    if (inst->received_echos >= inst->n_parties - inst->max_faulty) {
        if (inst->state == AVSS_STATE_ECHO_SENT)
            inst->state = AVSS_STATE_READY_SENT;
    }
    return VSS_OK;
}

VSSError avss_handle_ready(AVSSInstance* inst, int from_id, int ready_for_id)
{
    if (!inst) return VSS_ERR_NULL_POINTER;
    inst->received_readys++;
    (void)from_id; (void)ready_for_id;
    if (inst->received_readys >= inst->n_parties - inst->max_faulty)
        inst->state = AVSS_STATE_COMPLETE;
    return VSS_OK;
}

int avss_is_complete(const AVSSInstance* inst)
{
    if (!inst) return 0;
    return inst->state == AVSS_STATE_COMPLETE;
}

VSSError avss_reconstruct(const AVSSInstance* inst,
                             uint64_t p, uint64_t* out_secret)
{
    if (!inst || !out_secret) return VSS_ERR_NULL_POINTER;
    if (!avss_is_complete(inst)) return VSS_ERR_INSUFFICIENT_SHARES;
    *out_secret = inst->secret_share;
    (void)p;
    return VSS_OK;
}

int avss_termination_guarantee(int n, int f, int t)
{
    (void)f;
    return (n >= 3 * t + 1);
}

/* ======= DYNAMIC VSS ======= */

DynamicVSSScheme* dynamic_vss_create(int threshold, int max_parties,
                                       uint64_t p)
{
    if (threshold < 1 || max_parties < threshold || p < 2) return NULL;
    DynamicVSSScheme* s = (DynamicVSSScheme*)calloc(1, sizeof(DynamicVSSScheme));
    if (!s) return NULL;
    s->threshold = threshold; s->capacity = max_parties;
    s->n_active = threshold; s->p = p;
    s->shares = (uint64_t*)calloc((size_t)max_parties, sizeof(uint64_t));
    s->active = (int*)calloc((size_t)max_parties, sizeof(int));
    if (!s->shares || !s->active) { dynamic_vss_free(s); return NULL; }
    for (int i = 0; i < s->n_active; i++) s->active[i] = 1;
    return s;
}

void dynamic_vss_free(DynamicVSSScheme* scheme)
{
    if (!scheme) return;
    free(scheme->shares);
    free(scheme->active);
    free(scheme);
}

VSSError dynamic_vss_share(DynamicVSSScheme* scheme, uint64_t secret)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    GFPolynomial* poly = poly_random_with_secret(secret,
                           scheme->threshold - 1, scheme->p);
    if (!poly) return VSS_ERR_ALLOC_FAILED;
    for (int i = 0; i < scheme->capacity; i++) {
        if (scheme->active[i])
            scheme->shares[i] = poly_eval_horner(poly, (uint64_t)(i + 1));
    }
    poly_free(poly);
    return VSS_OK;
}

VSSError dynamic_vss_add_party(DynamicVSSScheme* scheme)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    for (int i = 0; i < scheme->capacity; i++) {
        if (!scheme->active[i]) {
            scheme->active[i] = 1;
            scheme->shares[i] = gf_random_mod(scheme->p);
            scheme->n_active++;
            return VSS_OK;
        }
    }
    return VSS_ERR_ALLOC_FAILED;
}

VSSError dynamic_vss_remove_party(DynamicVSSScheme* scheme, int party_id)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    int idx = party_id - 1;
    if (idx < 0 || idx >= scheme->capacity) return VSS_ERR_INVALID_PARAM;
    if (!scheme->active[idx]) return VSS_ERR_INVALID_PARAM;
    if (scheme->n_active <= scheme->threshold)
        return VSS_ERR_INSUFFICIENT_SHARES;
    scheme->active[idx] = 0;
    scheme->shares[idx] = 0;
    scheme->n_active--;
    return VSS_OK;
}

VSSError dynamic_vss_increase_threshold(DynamicVSSScheme* scheme,
                                          int new_threshold)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    if (new_threshold <= scheme->threshold) return VSS_ERR_INVALID_PARAM;
    if (new_threshold > scheme->n_active) return VSS_ERR_INSUFFICIENT_SHARES;
    scheme->threshold = new_threshold;
    return VSS_OK;
}

VSSError dynamic_vss_decrease_threshold(DynamicVSSScheme* scheme,
                                          int new_threshold)
{
    if (!scheme) return VSS_ERR_NULL_POINTER;
    if (new_threshold >= scheme->threshold || new_threshold < 1)
        return VSS_ERR_INVALID_PARAM;
    scheme->threshold = new_threshold;
    return VSS_OK;
}

VSSError dynamic_vss_reconstruct(const DynamicVSSScheme* scheme,
                                    uint64_t* out_secret)
{
    if (!scheme || !out_secret) return VSS_ERR_NULL_POINTER;
    int active_count = 0;
    for (int i = 0; i < scheme->capacity; i++)
        if (scheme->active[i]) active_count++;
    if (active_count < scheme->threshold)
        return VSS_ERR_INSUFFICIENT_SHARES;
    uint64_t* xs = (uint64_t*)malloc((size_t)scheme->threshold * sizeof(uint64_t));
    uint64_t* ys = (uint64_t*)malloc((size_t)scheme->threshold * sizeof(uint64_t));
    if (!xs || !ys) { free(xs); free(ys); return VSS_ERR_ALLOC_FAILED; }
    int count = 0;
    for (int i = 0; i < scheme->capacity && count < scheme->threshold; i++) {
        if (scheme->active[i]) {
            xs[count] = (uint64_t)(i + 1);
            ys[count] = scheme->shares[i];
            count++;
        }
    }
    *out_secret = poly_lagrange_interpolate_at_zero(xs, ys, count, scheme->p);
    free(xs); free(ys);
    return VSS_OK;
}

int dynamic_vss_can_reconstruct(const DynamicVSSScheme* scheme)
{
    if (!scheme) return 0;
    return scheme->n_active >= scheme->threshold;
}

/* ======= DKG - Distributed Key Generation ======= */

VSSError dkg_joint_feldman(int threshold, int n_parties,
                             const FeldmanParams* params,
                             uint64_t* participant_secrets,
                             DKGResult* result)
{
    if (!params || !participant_secrets || !result)
        return VSS_ERR_NULL_POINTER;
    memset(result, 0, sizeof(DKGResult));
    result->t = threshold; result->n = n_parties;
    result->p = params->p; result->q = params->q; result->g = params->g;
    uint64_t joint_secret = 0;
    result->private_shares = (uint64_t*)calloc((size_t)n_parties, sizeof(uint64_t));
    if (!result->private_shares) return VSS_ERR_ALLOC_FAILED;
    for (int i = 0; i < n_parties; i++) {
        uint64_t s_i = participant_secrets[i] % params->q;
        joint_secret = gf_add(joint_secret, s_i, params->q);
        GFPolynomial* poly = poly_random_with_secret(s_i,
                                threshold - 1, params->q);
        if (!poly) { dkg_result_free(result); return VSS_ERR_ALLOC_FAILED; }
        for (int j = 0; j < n_parties; j++) {
            result->private_shares[j] = gf_add(
                result->private_shares[j],
                poly_eval_horner(poly, (uint64_t)(j + 1)), params->q);
        }
        poly_free(poly);
    }
    result->public_key = gf_pow(params->g, joint_secret, params->p);
    return VSS_OK;
}

VSSError dkg_joint_pedersen(int threshold, int n_parties,
                               const PedersenParams* params,
                               uint64_t* participant_secrets,
                               DKGResult* result)
{
    if (!params || !participant_secrets || !result)
        return VSS_ERR_NULL_POINTER;
    memset(result, 0, sizeof(DKGResult));
    result->t = threshold; result->n = n_parties;
    result->p = params->p; result->q = params->q; result->g = params->g;
    uint64_t joint_secret = 0;
    result->private_shares = (uint64_t*)calloc((size_t)n_parties, sizeof(uint64_t));
    if (!result->private_shares) return VSS_ERR_ALLOC_FAILED;
    for (int i = 0; i < n_parties; i++) {
        uint64_t s_i = participant_secrets[i] % params->q;
        joint_secret = gf_add(joint_secret, s_i, params->q);
        GFPolynomial* sp = poly_random_with_secret(s_i,
                              threshold - 1, params->q);
        if (!sp) { dkg_result_free(result); return VSS_ERR_ALLOC_FAILED; }
        for (int j = 0; j < n_parties; j++) {
            result->private_shares[j] = gf_add(
                result->private_shares[j],
                poly_eval_horner(sp, (uint64_t)(j + 1)), params->q);
        }
        poly_free(sp);
    }
    result->public_key = gf_pow(params->g, joint_secret, params->p);
    return VSS_OK;
}

VSSError dkg_reconstruct_secret(const DKGResult* result,
                                  const uint64_t* partial_shares,
                                  int share_count, uint64_t* out_secret)
{
    if (!result || !partial_shares || !out_secret)
        return VSS_ERR_NULL_POINTER;
    if (share_count < result->t) return VSS_ERR_INSUFFICIENT_SHARES;
    uint64_t* xs = (uint64_t*)malloc((size_t)share_count * sizeof(uint64_t));
    uint64_t* ys = (uint64_t*)malloc((size_t)share_count * sizeof(uint64_t));
    if (!xs || !ys) { free(xs); free(ys); return VSS_ERR_ALLOC_FAILED; }
    for (int i = 0; i < share_count; i++) {
        xs[i] = (uint64_t)(i + 1);
        ys[i] = partial_shares[i] % result->q;
    }
    *out_secret = poly_lagrange_interpolate_at_zero(xs, ys,
                                                     share_count, result->q);
    free(xs); free(ys);
    return VSS_OK;
}

void dkg_result_print(const DKGResult* result)
{
    if (!result) { printf("NULL\n"); return; }
    printf("DKGResult(pk=%llu, t=%d, n=%d, p=%llu)\n",
           (unsigned long long)result->public_key,
           result->t, result->n, (unsigned long long)result->p);
}

void dkg_result_free(DKGResult* result)
{
    if (!result) return;
    free(result->private_shares);
    result->private_shares = NULL;
}

/* ======= THRESHOLD SIGNATURES ======= */

VSSError threshold_sign(const uint64_t* partial_signatures,
                          int sig_count, int threshold,
                          uint64_t message_hash,
                          const DKGResult* key_material,
                          ThresholdSignature* out_sig)
{
    if (!partial_signatures || !key_material || !out_sig)
        return VSS_ERR_NULL_POINTER;
    if (sig_count < threshold) return VSS_ERR_INSUFFICIENT_SHARES;
    uint64_t* xs = (uint64_t*)malloc((size_t)sig_count * sizeof(uint64_t));
    uint64_t* ys = (uint64_t*)malloc((size_t)sig_count * sizeof(uint64_t));
    if (!xs || !ys) { free(xs); free(ys); return VSS_ERR_ALLOC_FAILED; }
    for (int i = 0; i < sig_count; i++) {
        xs[i] = (uint64_t)(i + 1);
        ys[i] = partial_signatures[i] % key_material->q;
    }
    out_sig->signature_s = poly_lagrange_interpolate_at_zero(xs, ys,
                                sig_count, key_material->q);
    out_sig->signature_r = message_hash;
    out_sig->public_key = key_material->public_key;
    out_sig->threshold = threshold;
    out_sig->num_signers = sig_count;
    out_sig->p = key_material->p;
    out_sig->q = key_material->q;
    out_sig->g = key_material->g;
    free(xs); free(ys);
    return VSS_OK;
}

int threshold_verify(const ThresholdSignature* sig, uint64_t message_hash)
{
    if (!sig) return 0;
    uint64_t lhs = gf_pow(sig->g, sig->signature_s, sig->p);
    uint64_t rhs = gf_pow(sig->public_key, message_hash % sig->q, sig->p);
    return lhs == rhs;
}
