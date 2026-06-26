/*
 * oblivious_transfer.h - 1-out-of-2 Oblivious Transfer Protocol
 *
 * L1 Definitions: ObliviousTransfer, OTSender, OTReceiver
 * L3 Mathematical Structures: Public-key crypto, OT extension matrix
 * L4 Fundamental Laws: OT security (receiver privacy + sender privacy)
 * L5 Algorithms: Naor-Pinkas OT, IKNP OT Extension
 *
 * In 1-out-of-2 OT:
 * - Sender holds two messages (m0, m1)
 * - Receiver holds a choice bit b in {0,1}
 * - Receiver learns m_b, but NOT m_{1-b}
 * - Sender learns NOTHING about b
 *
 * This is a FUNDAMENTAL MPC primitive:
 * - OT implies general 2PC (Impagliazzo-Rudich, 1989)
 * - In Yao's garbled circuits, OT is used for the evaluator to obtain
 *   wire labels corresponding to its private inputs.
 *
 * OT Extension (IKNP 2003): Efficiently extend a small number of base OTs
 * to many OTs using only symmetric-key operations.
 *
 * References:
 *   Rabin (1981) - original OT concept
 *   Even-Goldreich-Lempel (1985) - 1-out-of-2 OT
 *   Naor-Pinkas (2001) - efficient OT from DDH
 *   Ishai-Kilian-Nissim-Petrank (2003) - OT extension
 *
 * Courses: Stanford CS355, MIT 6.875, Berkeley CS276
 */

#ifndef OBLIVIOUS_TRANSFER_H
#define OBLIVIOUS_TRANSFER_H

#include "wire_label.h"
#include <stdint.h>

/* L1: Messages for 1-out-of-2 OT */
typedef struct {
    WireLabel m0;   /* message for choice bit 0 */
    WireLabel m1;   /* message for choice bit 1 */
} OTMessagePair;

/* L1: OT protocol session state */
typedef struct {
    int    is_sender;       /* 1 if this party is sender, 0 if receiver */
    int    num_ots;         /* number of OT instances */
    /* Base OT state (for extension) */
    int    base_ots_done;   /* number of base OTs completed */
    int    num_base_ots;    /* number of base OTs for extension */
    /* Choice bits (receiver) */
    int*   choices;         /* receiver's choice bits */
    /* Messages (sender) */
    OTMessagePair* messages; /* sender's message pairs */
} OTSession;

/* L1: Base OT message structure */
typedef struct {
    uint8_t pk_m0[32];      /* public key for m0 */
    uint8_t pk_m1[32];      /* public key for m1 */
} OTBaseMessage;

/* L1: Base OT choice message */
typedef struct {
    uint8_t pk[32];         /* chosen public key */
    int     choice;         /* choice bit */
} OTBaseChoice;

/* =========================================================================
 * L5: OT Protocol Implementation (Simplified for educational purposes)
 * ========================================================================= */

/* Initialize an OT session.
 * num_base_ots: number of base OTs for extension (e.g., 128)
 * is_sender: 1 for sender, 0 for receiver */
OTSession* ot_session_create(int is_sender, int num_ots, int num_base_ots);
void ot_session_free(OTSession* session);

/* SENDER: Prepare message pairs for all OT instances.
 * message_pairs[i] = {m0[i], m1[i]} */
void ot_sender_prepare(OTSession* session,
                        const OTMessagePair* message_pairs, int count);

/* RECEIVER: Set choice bits for all OT instances.
 * choices[i] in {0,1} */
void ot_receiver_set_choices(OTSession* session, const int* choices, int count);

/* RECEIVER: Obtain the chosen messages.
 * results[i] = message i according to choices[i] */
void ot_receiver_obtain(OTSession* session, WireLabel* results, int count);

/* =========================================================================
 * L5: Base OT Protocol (Naor-Pinkas simplified)
 * ========================================================================= */

/* SENDER step 1: Generate message for base OT */
OTBaseMessage ot_base_sender_msg(void);

/* RECEIVER step 1: Generate choice message for base OT */
OTBaseChoice ot_base_receiver_choice(int choice, const OTBaseMessage* sender_msg);

/* SENDER step 2: Encrypt messages and send */
OTMessagePair ot_base_sender_respond(const OTBaseChoice* choice_msg,
                                      const WireLabel* m0,
                                      const WireLabel* m1);

/* RECEIVER step 2: Decrypt chosen message */
WireLabel ot_base_receiver_decrypt(const OTBaseChoice* my_choice,
                                    const OTMessagePair* response);

/* =========================================================================
 * L8: OT Extension (IKNP 2003)
 * Extends k base OTs to n OTs using symmetric operations only.
 * ========================================================================= */

/* Initialize OT extension. Assumes base OTs already completed. */
int ot_extend_initialize(OTSession* session);

/* Extend OTs: uses a PRG-based matrix transpose trick.
 * Sender generates two n x k matrices T0, T1.
 * Receiver generates one n x k matrix R, with rows = T_{choice} rows. */
int ot_extend_execute(OTSession* session, int desired_ots);

/* =========================================================================
 * L7: Application-specific OT Helpers
 * ========================================================================= */

/* Prepare OT messages for Yao's garbled circuit input transfer.
 * For each input wire of the evaluator, prepare (k_w^0, k_w^1) as OT messages. */
OTMessagePair* ot_prepare_wire_labels(const WireEncodingPair* wire_encodings,
                                       int num_wires);

/* Decode results from OT transfer back to wire labels */
void ot_decode_to_labels(const WireLabel* results,
                          const int* choices,
                          WireEncoding* decoded,
                          int num_wires);

#endif /* OBLIVIOUS_TRANSFER_H */
