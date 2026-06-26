/*
 * vss_advanced.h ¡ª Advanced VSS Topics
 *
 * Implements advanced Verifiable Secret Sharing variants and extensions:
 *   1. Publicly Verifiable Secret Sharing (PVSS)
 *   2. Proactive Secret Sharing (PSS)
 *   3. Asynchronous VSS (AVSS)
 *   4. Dynamic VSS
 *   5. Distributed Key Generation (DKG) using VSS
 *   6. Threshold Signatures using VSS
 *
 * Knowledge coverage:
 *   L7: Distributed key generation, threshold cryptography
 *   L8: Proactive security, asynchronous protocols, PVSS
 *   L9: Post-quantum VSS directions
 *
 * Reference: Stadler (PKC 1996), Herzberg et al. (CRYPTO 1995),
 *   Canetti, Rabin (STOC 1993), Gennaro et al. (1999)
 * Courses: MIT 6.876, Stanford CS355
 */

#ifndef VSS_ADVANCED_H
#define VSS_ADVANCED_H

#include <stdlib.h>
#include <stdint.h>
#include "vss_types.h"
#include "finite_field.h"
#include "polynomial.h"

/* Publicly Verifiable Secret Sharing (PVSS) */
typedef struct {
    uint64_t  p;
    uint64_t  q;
    uint64_t  g;
    uint64_t* enc_shares;
    uint64_t* pub_keys;
    uint64_t* proofs;
    int       threshold;
    int       n_parties;
} PVSSScheme;

PVSSScheme* pvss_create(int threshold, int n_parties,
                         uint64_t p, uint64_t q, uint64_t g);
void        pvss_free(PVSSScheme* scheme);
VSSError    pvss_distribute(PVSSScheme* scheme, uint64_t secret,
                              const uint64_t* participant_pubkeys);
int         pvss_verify_all(const PVSSScheme* scheme);
int         pvss_verify_share(const PVSSScheme* scheme, int party_id);
VSSError    pvss_decrypt_share(const PVSSScheme* scheme,
                                 int party_id, uint64_t private_key,
                                 uint64_t* out_share);
VSSError    pvss_reconstruct(const uint64_t* decrypted_shares,
                               int share_count, int threshold,
                               uint64_t p, uint64_t* out_secret);

/* Proactive Secret Sharing (PSS) */
typedef struct {
    uint64_t* shares;
    int       threshold;
    int       n_parties;
    uint64_t  p;
    int       epoch;
} ProactiveScheme;

ProactiveScheme* proactive_create(int threshold, int n_parties,
                                    uint64_t p);
void             proactive_free(ProactiveScheme* scheme);
VSSError         proactive_refresh(ProactiveScheme* scheme);
VSSError         proactive_refresh_with_verification(
                     ProactiveScheme* scheme,
                     uint64_t* verification_data);
int              proactive_verify_refresh(const ProactiveScheme* scheme,
                                            const uint64_t* old_verification);
VSSError         proactive_reconstruct(const ProactiveScheme* scheme,
                                         uint64_t* out_secret);
int              proactive_detect_corruption(const ProactiveScheme* scheme);

/* Asynchronous VSS (AVSS) */
typedef enum {
    AVSS_STATE_INIT = 0,
    AVSS_STATE_SHARE_SENT,
    AVSS_STATE_ECHO_SENT,
    AVSS_STATE_READY_SENT,
    AVSS_STATE_COMPLETE
} AVSSState;

typedef struct {
    uint64_t  secret_share;
    uint64_t  commitment;
    AVSSState state;
    int       sender_id;
    int       received_echos;
    int       received_readys;
    int       n_parties;
    int       threshold;
    int       max_faulty;
} AVSSInstance;

AVSSInstance* avss_create(int threshold, int n_parties,
                            int node_id);
void          avss_free(AVSSInstance* inst);
VSSError      avss_dealer_share(AVSSInstance* inst,
                                   uint64_t secret, uint64_t p);
VSSError      avss_handle_share(AVSSInstance* inst,
                                   int from_id, uint64_t share,
                                   uint64_t commitment);
VSSError      avss_handle_echo(AVSSInstance* inst,
                                  int from_id, int echo_for_id);
VSSError      avss_handle_ready(AVSSInstance* inst,
                                   int from_id, int ready_for_id);
int           avss_is_complete(const AVSSInstance* inst);
VSSError      avss_reconstruct(const AVSSInstance* inst,
                                 uint64_t p, uint64_t* out_secret);
int           avss_termination_guarantee(int n, int f, int t);

/* Dynamic VSS */
typedef struct {
    uint64_t* shares;
    int*      active;
    int       threshold;
    int       capacity;
    int       n_active;
    uint64_t  p;
} DynamicVSSScheme;

DynamicVSSScheme* dynamic_vss_create(int threshold, int max_parties,
                                       uint64_t p);
void              dynamic_vss_free(DynamicVSSScheme* scheme);
VSSError          dynamic_vss_share(DynamicVSSScheme* scheme,
                                      uint64_t secret);
VSSError          dynamic_vss_add_party(DynamicVSSScheme* scheme);
VSSError          dynamic_vss_remove_party(DynamicVSSScheme* scheme,
                                              int party_id);
VSSError          dynamic_vss_increase_threshold(
                      DynamicVSSScheme* scheme, int new_threshold);
VSSError          dynamic_vss_decrease_threshold(
                      DynamicVSSScheme* scheme, int new_threshold);
VSSError          dynamic_vss_reconstruct(const DynamicVSSScheme* scheme,
                                             uint64_t* out_secret);
int               dynamic_vss_can_reconstruct(const DynamicVSSScheme* scheme);

/* Distributed Key Generation (DKG) */
VSSError dkg_joint_feldman(int threshold, int n_parties,
                             const FeldmanParams* params,
                             uint64_t* participant_secrets,
                             DKGResult* result);
VSSError dkg_joint_pedersen(int threshold, int n_parties,
                              const PedersenParams* params,
                              uint64_t* participant_secrets,
                              DKGResult* result);
VSSError dkg_reconstruct_secret(const DKGResult* result,
                                  const uint64_t* partial_shares,
                                  int share_count,
                                  uint64_t* out_secret);
void     dkg_result_print(const DKGResult* result);
void     dkg_result_free(DKGResult* result);

/* Threshold Signatures */
typedef struct {
    uint64_t  signature_r;
    uint64_t  signature_s;
    uint64_t  public_key;
    int       threshold;
    int       num_signers;
    uint64_t  p, q, g;
} ThresholdSignature;

VSSError threshold_sign(const uint64_t* partial_signatures,
                          int sig_count, int threshold,
                          uint64_t message_hash,
                          const DKGResult* key_material,
                          ThresholdSignature* out_sig);
int      threshold_verify(const ThresholdSignature* sig,
                            uint64_t message_hash);

#endif /* VSS_ADVANCED_H */
