/*
 * ot_core.h ? Oblivious Transfer: Core Definitions & Structures
 *
 * Oblivious Transfer (OT) is a fundamental cryptographic primitive introduced
 * by Michael O. Rabin in 1981. It is the atomic building block for secure
 * multi-party computation (MPC).
 *
 * L1 - Definitions:
 *   OT (Rabin): Sender S has secret bit b \in {0,1}.
 *     - Receiver R receives b with probability 1/2.
 *     - S learns nothing about whether R received b.
 *     - R learns nothing about b when the transfer fails.
 *
 *   1-out-of-2 OT (Even-Goldreich-Lempel, 1985):
 *     - Sender holds two messages (m_0, m_1).
 *     - Receiver holds choice bit \sigma \in {0,1}.
 *     - R receives m_sigma; R learns nothing about m_{1-sigma}.
 *     - S learns nothing about sigma.
 *
 *   1-out-of-n OT:
 *     - Sender holds n messages (m_1, ..., m_n).
 *     - Receiver holds index i \in {1,...,n}.
 *     - R receives m_i; learns nothing about m_j for j \neq i.
 *
 * L2 - Core Concepts:
 *   - Semi-honest (honest-but-curious) security model
 *   - Malicious security model
 *   - OT as "complete" for MPC (Kilian 1988, GMW 1987)
 *   - Computational security: reduction to factoring/RSA
 *   - Information-theoretic OT impossibility (without assumptions)
 *
 * Reference:
 *   Rabin, "How to Exchange Secrets by Oblivious Transfer" (1981)
 *   Even, Goldreich, Lempel, "A Randomized Protocol for Signing Contracts" (1985)
 *   Kilian, "Founding Cryptography on Oblivious Transfer" (STOC 1988)
 *   Goldreich, Micali, Wigderson, "How to Play Any Mental Game" (STOC 1987)
 *
 * Courses: MIT 6.857, Stanford CS355, Berkeley CS276, Princeton COS 433
 */

#ifndef OT_CORE_H
#define OT_CORE_H

#include <stdlib.h>
#include <stdint.h>
#include <string.h>

/* -- Security Parameters -- */
#define OT_SECPARAM_MIN      128
#define OT_SECPARAM_DEFAULT 2048
#define OT_HASH_LEN          32
#define OT_MAX_MSG_LEN     4096

/* -- Message Types -- */
typedef struct {
    uint8_t* data;
    size_t   len;
    size_t   cap;
} OTMessage;

/* -- OT Variant Enumeration -- */
typedef enum {
    OT_RABIN_1981 = 0,
    OT_ONE_OF_TWO = 1,
    OT_ONE_OF_N   = 2,
    OT_STRING     = 3,
    OT_CORRELATED = 4,
    OT_EXTENDED   = 5,
    OT_RANDOM     = 6,
} OTVariant;

/* -- Security Model -- */
typedef enum {
    OT_SEMI_HONEST = 0,
    OT_MALICIOUS   = 1,
    OT_COVERT      = 2,
    OT_UC          = 3,
} OTSecurityModel;

/* -- OT Protocol State -- */
typedef struct {
    OTVariant       variant;
    OTSecurityModel sec_model;
    int             secparam;
    int             initialized;
    char*           protocol_name;
} OTProtocol;

/* -- Sender State -- */
typedef struct {
    OTProtocol*  proto;
    OTMessage*   messages;
    int          n_messages;
    uint8_t*     randomness;
    size_t       rand_len;
    void*        crypto_state;
    int          transfer_done;
} OTSender;

/* -- Receiver State -- */
typedef struct {
    OTProtocol*  proto;
    int          choice_index;
    uint8_t*     randomness;
    size_t       rand_len;
    void*        crypto_state;
    OTMessage    received;
    int          received_valid;
} OTReceiver;

/* -- OT Transcript (for simulation proofs) -- */
typedef struct {
    uint8_t*  sender_msg1;
    size_t    sender_msg1_len;
    uint8_t*  receiver_msg;
    size_t    receiver_msg_len;
    uint8_t*  sender_msg2;
    size_t    sender_msg2_len;
    int       round;
} OTTranscript;

/* -- OT Result -- */
typedef enum {
    OT_SUCCESS           = 0,
    OT_TRANSFER_RECEIVED = 1,
    OT_TRANSFER_LOST     = 2,
    OT_ERR_INVALID_PARAM = -1,
    OT_ERR_CRYPTO_FAIL   = -2,
    OT_ERR_PROTO_FAIL    = -3,
} OTResult;

/* Core API */
OTProtocol*  ot_protocol_create(OTVariant variant, OTSecurityModel sec, int secparam);
void         ot_protocol_free(OTProtocol* proto);
const char*  ot_variant_name(OTVariant v);
const char*  ot_security_name(OTSecurityModel m);
int          ot_protocol_validate(const OTProtocol* proto);

OTSender*    ot_sender_create(OTProtocol* proto);
void         ot_sender_free(OTSender* s);
int          ot_sender_set_messages(OTSender* s, const uint8_t** msgs, const size_t* lens, int n);
int          ot_sender_set_bit(OTSender* s, uint8_t bit);
OTResult     ot_sender_execute(OTSender* s, OTTranscript* transcript);
OTMessage*   ot_sender_get_message(OTSender* s, int index);

OTReceiver*  ot_receiver_create(OTProtocol* proto, int choice);
void         ot_receiver_free(OTReceiver* r);
OTResult     ot_receiver_execute(OTReceiver* r, OTTranscript* transcript);
int          ot_receiver_get_bit(const OTReceiver* r);
OTMessage*   ot_receiver_get_received(OTReceiver* r);

OTTranscript* ot_transcript_create(void);
void          ot_transcript_free(OTTranscript* t);
void          ot_transcript_print(const OTTranscript* t);

OTMessage* ot_message_create(const uint8_t* data, size_t len);
OTMessage* ot_message_create_random(size_t len);
void       ot_message_free(OTMessage* msg);
int        ot_message_equal(const OTMessage* a, const OTMessage* b);
void       ot_message_print(const OTMessage* msg, const char* label);

int ot_check_correctness(OTReceiver* r, OTSender* s, int expected_choice);
int ot_check_sender_privacy(OTTranscript* t, int n_msgs);
int ot_check_receiver_privacy(OTTranscript* t);

#endif /* OT_CORE_H */
