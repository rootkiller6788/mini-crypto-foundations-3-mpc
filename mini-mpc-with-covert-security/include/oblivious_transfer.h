/*
 * oblivious_transfer.h - Oblivious Transfer Protocols for MPC
 *
 * L1 Definitions:
 *   - 1-out-of-2 OT: sender has two messages (m0, m1); receiver chooses
 *     bit b and learns m_b. Sender learns nothing; receiver learns only m_b.
 *   - OT extension: amortize many OTs from few base OTs using symmetric crypto.
 *
 * L2 Core Concepts:
 *   - OT is a fundamental MPC primitive. Complete for secure computation:
 *     any poly-time function has a GMW-style MPC using OT + Boolean circuits.
 *   - Bellare-Micali OT (1989): based on DH assumption.
 *   - Naor-Pinkas OT: efficient OT with random oracle model.
 *   - OT Extension (Ishai-Kilian-Nissim-Petrank, CRYPTO 2003):
 *     expand k base OTs into poly(k) OTs using only symmetric-key ops.
 *
 * L3 Mathematical Structures:
 *   - Cyclic group G of prime order q, generator g
 *   - Decisional Diffie-Hellman (DDH) assumption
 *   - Random oracle H: G -> {0,1}^n
 *
 * L4 Fundamental Theorems:
 *   - Kilian (STOC 1988): OT is complete for secure 2PC.
 *   - IKNP03 Theorem: k base OTs expand to poly(k) OTs.
 *
 * L5 Algorithms:
 *   - Bellare-Micali OT: 3-round, 3 exponentiations per party.
 *   - Naor-Pinkas OT: 2-round with random oracle.
 *   - IKNP OT Extension: matrix transposition trick.
 *
 * Reference:
 *   Rabin, "How to exchange secrets by oblivious transfer", TR-81, 1981
 *   Even, Goldreich, Lempel, "A randomized protocol for signing contracts",
 *     CACM 28(6):637-647, 1985
 *   Ishai, Kilian, Nissim, Petrank, "Extending Oblivious Transfers
 *     Efficiently", CRYPTO 2003
 *
 * Courses: Princeton COS 522, CMU 15-455/855, MIT 6.876
 */

#ifndef OBLIVIOUS_TRANSFER_H
#define OBLIVIOUS_TRANSFER_H

#include <stdlib.h>
#include <stdint.h>

#define OT_MESSAGE_BYTES  32
#define OT_EXTENSION_BASE  128

/* Sender's two messages */
typedef struct {
    uint8_t m0[OT_MESSAGE_BYTES];
    uint8_t m1[OT_MESSAGE_BYTES];
    int     msg_id;
} OT_SenderMsg;

/* Receiver's choice bit and derived public key */
typedef struct {
    uint8_t choice_bit;
    uint8_t pk[OT_MESSAGE_BYTES];
    int     msg_id;
} OT_ReceiverChoice;

/* Response from sender to receiver */
typedef struct {
    uint8_t e0[OT_MESSAGE_BYTES];
    uint8_t e1[OT_MESSAGE_BYTES];
    int     msg_id;
} OT_SenderResponse;

/* ---- Bellare-Micali OT (DDH-based) ---- */

/* Receiver: generate message encoding choice bit c (0 or 1). */
int ot_bm_receiver_choose(uint8_t choice_bit,
                          OT_ReceiverChoice *choice_out);

/* Sender: given receiver's pk0, pk1, encrypt m0,m1. */
int ot_bm_sender_respond(const OT_ReceiverChoice *choice,
                         const OT_SenderMsg *msg,
                         OT_SenderResponse *response_out);

/* Receiver: decrypt the chosen message. */
int ot_bm_receiver_decrypt(const OT_ReceiverChoice *choice,
                           const OT_SenderResponse *response,
                           int choice_bit,
                           uint8_t *message_out);

/* ---- Naor-Pinkas OT (Random Oracle model) ---- */
int ot_np_execute(const OT_SenderMsg *msg, int choice_bit,
                  uint8_t *message_out);

/* ---- OT Extension (IKNP03) ---- */

/*
 * IKNP03 OT Extension: expand k base OTs into m >> k OTs.
 *
 * Core idea:
 *   1. Run k base OTs (reversed roles).
 *   2. Receiver builds m x k bit matrix T.
 *   3. Sender sends masked messages using column-wise encryption.
 *   4. Receiver can decrypt exactly one message per row.
 *
 * Parameters:
 *   base_ots      - k base OT results
 *   k             - number of base OTs (e.g., 128)
 *   m             - number of extended OTs (can be >> k)
 *   sender_msgs   - m pairs of messages from sender
 *   choice_bits   - m choice bits from receiver
 *   results_out   - m decrypted messages for receiver
 *
 * Returns 0 on success.
 */
int ot_extend_iknp(const uint8_t *base_ots, int k, int m,
                   const uint8_t (*sender_msgs)[2][OT_MESSAGE_BYTES],
                   const uint8_t *choice_bits,
                   uint8_t *results_out);

/* ---- Simulation-friendly OT ---- */

/*
 * Simulated OT for testing/demonstration.
 * Uses a simple PRG-based construction suitable for demonstrating
 * the OT interface in MPC protocols.
 */
int ot_simulated(uint8_t *m0, uint8_t *m1, int choice_bit,
                 uint8_t *result);

/* ---- OT Batch API ---- */

/* Run n OTs in batch between sender and receiver */
int ot_batch(int n,
             const uint8_t (*sender_msgs)[2][OT_MESSAGE_BYTES],
             const uint8_t *choice_bits,
             uint8_t *results);

/* ---- Utilities ---- */
void ot_print_message(const uint8_t *msg);
void ot_print_choice(const OT_ReceiverChoice *choice);
void ot_print_response(const OT_SenderResponse *resp);

#endif /* OBLIVIOUS_TRANSFER_H */
