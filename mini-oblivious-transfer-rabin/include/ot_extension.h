/*
 * ot_extension.h ? OT Extension and Advanced Protocols
 *
 * L5 - OT Extension (IKNP 2003):
 *   Given a small number k of base OTs (typically k = secparam),
 *   efficiently realize polynomially many (m >> k) OTs using only
 *   symmetric-key operations (hash functions + PRG).
 *
 * L7 - Application: Garbled Circuit Integration
 *   - OT is used in Yao's garbled circuit protocol for 2PC
 *   - For each input wire known to the evaluator, one OT is needed
 *   - OT extension makes this practical (amortized cost: ~3 hash evals/OT)
 *
 * L8 - Advanced Topics:
 *   - Random OT: both messages are random, no sender input needed
 *   - Correlated OT: messages satisfy m1 = f(m0) for known f
 *   - UC-secure OT framework
 *
 * Reference:
 *   Ishai, Kilian, Nissim, Petrank, "Extending Oblivious Transfers Efficiently"
 *     CRYPTO 2003
 *   Asharov, Lindell, Schneider, Zohner, "More Efficient OT Extension"
 *     Journal of Cryptology 2017
 *   Kolesnikov, Kumaresan, "Improved OT Extension" (CRYPTO 2013)
 */

#ifndef OT_EXTENSION_H
#define OT_EXTENSION_H

#include "ot_core.h"
#include <stdint.h>

/* -- IKNP OT Extension Parameters -- */
#define IKNP_BASE_OT_COUNT   128
#define IKNP_MAX_EXT_OTS    1048576
#define IKNP_CODE_SIZE      8

/* -- Base OT for Extension -- */
typedef struct {
    OTMessage  m0[IKNP_BASE_OT_COUNT];
    OTMessage  m1[IKNP_BASE_OT_COUNT];
    int        count;
    int        done;
} IKNPBaseOTs;

/* -- OT Extension Sender State -- */
typedef struct {
    uint8_t*  seed;
    size_t    seed_len;
    uint8_t*  T;               /* Matrix T: rows = base OT count, cols = ext OT count */
    size_t    T_rows, T_cols;
    uint8_t*  choices;         /* Receiver's choices from base OTs */
    size_t    choices_len;
    uint8_t** msgs0;           /* Extended OT messages */
    uint8_t** msgs1;
    size_t*   msg_lens;
    int       n_ext_ots;
    int       prepared;
} OTExtSender;

/* -- OT Extension Receiver State -- */
typedef struct {
    uint8_t*  seed;
    size_t    seed_len;
    uint8_t*  s;               /* Choice bits for extended OTs */
    size_t    s_len;
    uint8_t** ks;              /* Keys for each base OT column */
    size_t*   ks_lens;
    uint8_t** received;
    size_t*   recv_lens;
    int       n_ext_ots;
    int       prepared;
} OTExtReceiver;

/* -- IKNP Protocol API -- */
IKNPBaseOTs* iknp_base_ots_create(int count);
void         iknp_base_ots_free(IKNPBaseOTs* base);
int          iknp_base_ots_execute(IKNPBaseOTs* base);

OTExtSender*   ot_ext_sender_create(int n_ext_ots);
void           ot_ext_sender_free(OTExtSender* ext);
int            ot_ext_sender_prepare(OTExtSender* ext, const IKNPBaseOTs* base,
                                     const uint8_t** msgs0, const uint8_t** msgs1,
                                     const size_t* lens, int n);
int            ot_ext_sender_send(OTExtSender* ext,
                                   const uint8_t* receiver_payload, size_t pay_len,
                                   uint8_t** out, size_t* out_len);

OTExtReceiver* ot_ext_receiver_create(int n_ext_ots, const uint8_t* choices);
void           ot_ext_receiver_free(OTExtReceiver* ext);
int            ot_ext_receiver_prepare(OTExtReceiver* ext, const IKNPBaseOTs* base);
int            ot_ext_receiver_receive(OTExtReceiver* ext,
                                        uint8_t** out_payload, size_t* pay_len);
int            ot_ext_receiver_decode(OTExtReceiver* ext,
                                       const uint8_t* sender_reply, size_t reply_len);

/* -- Random OT (L8) -- */
typedef struct {
    OTMessage  r0;
    OTMessage  r1;
    OTMessage  received;
    int        choice;
} OTRandomOT;

OTRandomOT* ot_random_generate(OTReceiver* r, OTSender* s);
void        ot_random_free(OTRandomOT* rot);

/* -- Correlated OT (L8) -- */
typedef uint8_t* (*OTCorrelationFunc)(const uint8_t* x, size_t x_len, size_t* out_len);

int ot_correlated_send(OTSender* s, OTCorrelationFunc f,
                        const uint8_t* x, size_t x_len,
                        OTReceiver* r);
int ot_correlated_receive(OTReceiver* r,
                           const uint8_t* server_reply, size_t reply_len,
                           uint8_t** out, size_t* out_len);

/* -- OT Efficiency Analysis -- */
typedef struct {
    int      base_ot_count;
    int      ext_ot_count;
    int      total_hash_evals;
    int      total_comm_bytes;
    double   amortized_hash_per_ot;
    double   amortized_comm_per_ot;
} OTEfficiencyReport;

void ot_ext_efficiency_report(int n_ext, OTEfficiencyReport* report);
void ot_ext_efficiency_print(const OTEfficiencyReport* report);

/* Garbled Circuit Integration (L7) */
int  ot_garbled_evaluate_input(const OTReceiver* r, int wire_count);
void ot_garbled_prepare_labels(OTSender* s, int wire_count,
                                uint8_t** labels0, uint8_t** labels1);

#endif /* OT_EXTENSION_H */
