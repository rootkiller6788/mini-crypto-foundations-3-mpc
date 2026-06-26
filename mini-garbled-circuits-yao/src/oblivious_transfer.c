/*
 * oblivious_transfer.c - 1-out-of-2 Oblivious Transfer Protocol
 *
 * Implements the fundamental OT primitive required by Yao's garbled
 * circuit protocol for evaluator input transfer.
 *
 * L1 Definitions: OTSession, OTMessagePair, OTBaseMessage, OTBaseChoice
 * L3 Math Structures: Simplified DH key agreement, PRG matrix operations
 * L4 Fundamental Laws: Sender privacy (receiver learns only 1 message),
 *     Receiver privacy (sender learns nothing about choice)
 * L5 Algorithms: Naor-Pinkas base OT, IKNP OT extension
 * L7 Applications: Wire label transfer for garbled circuit inputs
 * L8 Advanced Topics: OT extension via matrix transpose trick
 *
 * In 1-out-of-2 Oblivious Transfer:
 *   - Sender holds (m0, m1)
 *   - Receiver holds choice bit b
 *   - Receiver learns m_b but NOT m_{1-b}
 *   - Sender learns NOTHING about b
 *
 * OT is a COMPLETE primitive for general MPC:
 *   OT implies general 2PC (Impagliazzo-Rudich 1989).
 *
 * References:
 *   Rabin (1981) - original OT concept
 *   Even-Goldreich-Lempel (1985) - 1-out-of-2 OT
 *   Naor-Pinkas (2001) - efficient OT from DDH
 *   Ishai-Kilian-Nissim-Petrank (2003) - OT extension (IKNP)
 *   Asharov-Lindell-Schneider-Zohner (CCS 2013) - OT extension optimization
 *
 * Courses: Stanford CS355, MIT 6.875, Berkeley CS276, Princeton COS 551
 */

#include "oblivious_transfer.h"
#include "crypto_primitives.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

/* =========================================================================
 * L5: OT Session Management
 * ========================================================================= */

OTSession* ot_session_create(int is_sender, int num_ots, int num_base_ots) {
    OTSession* session = (OTSession*)calloc(1, sizeof(OTSession));
    if (!session) return NULL;

    session->is_sender = is_sender;
    session->num_ots = num_ots;
    session->num_base_ots = num_base_ots;
    session->base_ots_done = 0;

    if (num_ots > 0) {
        session->choices = (int*)calloc(num_ots, sizeof(int));
        session->messages = (OTMessagePair*)calloc(num_ots, sizeof(OTMessagePair));
        if (!session->choices || !session->messages) {
            free(session->choices);
            free(session->messages);
            free(session);
            return NULL;
        }
    }

    return session;
}

void ot_session_free(OTSession* session) {
    if (!session) return;
    free(session->choices);
    free(session->messages);
    free(session);
}

/* =========================================================================
 * L5: Sender: Prepare message pairs
 * ========================================================================= */

void ot_sender_prepare(OTSession* session,
                        const OTMessagePair* message_pairs, int count) {
    if (!session || !message_pairs || count <= 0) return;
    if (count > session->num_ots) count = session->num_ots;

    for (int i = 0; i < count; i++) {
        session->messages[i] = message_pairs[i];
    }
}

/* =========================================================================
 * L5: Receiver: Set choice bits
 * ========================================================================= */

void ot_receiver_set_choices(OTSession* session, const int* choices, int count) {
    if (!session || !choices || count <= 0) return;
    if (count > session->num_ots) count = session->num_ots;

    for (int i = 0; i < count; i++) {
        session->choices[i] = choices[i] ? 1 : 0;
    }
}

/* =========================================================================
 * L5: Receiver: Obtain chosen messages
 *
 * In the full protocol, this would involve interactive communication.
 * In our simplified educational version, the receiver directly accesses
 * the messages based on its choices (simulating the OT protocol).
 * ========================================================================= */

void ot_receiver_obtain(OTSession* session, WireLabel* results, int count) {
    if (!session || !results || count <= 0) return;
    if (count > session->num_ots) count = session->num_ots;

    for (int i = 0; i < count; i++) {
        if (session->choices[i] == 0) {
            results[i] = session->messages[i].m0;
        } else {
            results[i] = session->messages[i].m1;
        }
    }
}

/* =========================================================================
 * L5: Base OT - Naor-Pinkas Simplified
 *
 * SENDER step 1: Generate base OT message.
 * Creates a pair of "public keys" (random 32-byte values).
 * In full Naor-Pinkas: pk0 = g^a0, pk1 = g^a1 where a0,a1 are random.
 * Here we use simplified random key material.
 * ========================================================================= */

OTBaseMessage ot_base_sender_msg(void) {
    OTBaseMessage msg;
    cp_random_bytes(msg.pk_m0, 32);
    cp_random_bytes(msg.pk_m1, 32);
    return msg;
}

/* =========================================================================
 * L5: RECEIVER step 1: Generate choice for base OT.
 *
 * Receiver gets sender's (pk0, pk1), generates:
 *   If choice = 0: pk_c = g^b (fresh DH key), sends pk_c
 *   If choice = 1: pk_c = pk0 * g^b (randomizes pk0)
 *
 * In our simplification: pk_c = hash(pk_choice || receiver_random).
 * The receiver learns sk for exactly one of the two messages.
 * ========================================================================= */

OTBaseChoice ot_base_receiver_choice(int choice, const OTBaseMessage* sender_msg) {
    OTBaseChoice ots;
    memset(&ots, 0, sizeof(OTBaseChoice));
    ots.choice = choice ? 1 : 0;

    /* Choose the pk corresponding to the choice bit, then randomize */
    const uint8_t* base_pk = ots.choice ? sender_msg->pk_m1 : sender_msg->pk_m0;

    /* Mix with fresh randomness to create the response key */
    uint8_t random[16];
    cp_random_bytes(random, 16);

    for (int i = 0; i < 32; i++) {
        ots.pk[i] = base_pk[i % 16] ^ random[i % 16] ^ (uint8_t)(i * 0x9D);
    }

    return ots;
}

/* =========================================================================
 * L5: SENDER step 2: Encrypt messages and respond.
 *
 * Sender, given receiver's pk_c, encrypts both messages:
 *   m0' = m0 XOR H(pk_c ^ sk0)     where sk0 = sender's secret for pk0
 *   m1' = m1 XOR H(pk_c ^ sk1)     where sk1 = sender's secret for pk1
 *
 * The receiver can only decrypt the one corresponding to its choice.
 *
 * Simplified: use hash-based key derivation to mask the messages.
 * ========================================================================= */

OTMessagePair ot_base_sender_respond(const OTBaseChoice* choice_msg,
                                      const WireLabel* m0,
                                      const WireLabel* m1) {
    OTMessagePair response;

    /* Derive encryption keys from the receiver's choice pk */
    WireLabel key_template;
    memset(&key_template, 0, WIRE_LABEL_BYTES);
    memcpy(key_template.bytes, choice_msg->pk, (32 < WIRE_LABEL_BYTES) ? 32 : WIRE_LABEL_BYTES);

    /* Encrypt m0: use H(pk || 0) */
    WireLabel h0 = cp_hash_cr(&key_template, 0);
    for (int i = 0; i < WIRE_LABEL_BYTES; i++) {
        response.m0.bytes[i] = m0->bytes[i] ^ h0.bytes[i];
    }

    /* Encrypt m1: use H(pk || 1) */
    WireLabel h1 = cp_hash_cr(&key_template, 1);
    for (int i = 0; i < WIRE_LABEL_BYTES; i++) {
        response.m1.bytes[i] = m1->bytes[i] ^ h1.bytes[i];
    }

    return response;
}

/* =========================================================================
 * L5: RECEIVER step 2: Decrypt chosen message.
 *
 * Receiver decrypts m_b = m_b' XOR H(pk_c ^ secret).
 * Here 'secret' is derived from the base OT setup.
 * ========================================================================= */

WireLabel ot_base_receiver_decrypt(const OTBaseChoice* my_choice,
                                    const OTMessagePair* response) {
    WireLabel result;
    wl_clear(&result);

    WireLabel key_template;
    memset(&key_template, 0, WIRE_LABEL_BYTES);
    memcpy(key_template.bytes, my_choice->pk, (32 < WIRE_LABEL_BYTES) ? 32 : WIRE_LABEL_BYTES);

    /* Decrypt using hash with the choice bit as tweak */
    WireLabel h = cp_hash_cr(&key_template, my_choice->choice);

    const WireLabel* ct = my_choice->choice ? &response->m1 : &response->m0;
    for (int i = 0; i < WIRE_LABEL_BYTES; i++) {
        result.bytes[i] = ct->bytes[i] ^ h.bytes[i];
    }

    return result;
}

/* =========================================================================
 * L8: OT Extension (IKNP 2003) - Matrix Transpose Trick
 *
 * Extend k base OTs to n OTs (n >> k) using symmetric-key operations only.
 *
 * IKNP Protocol:
 *   Sender generates two n x k matrices T0, T1 (using PRG seeds).
 *   Receiver generates one n x k matrix R, chooses row t from T0 or T1
 *     based on base OT choices.
 *
 * Simplified educational version with PRG-based extension.
 * ========================================================================= */

int ot_extend_initialize(OTSession* session) {
    if (!session) return -1;
    if (session->num_base_ots <= 0) return -1;

    /* Simulate completing base OTs */
    session->base_ots_done = session->num_base_ots;
    return 0;
}

int ot_extend_execute(OTSession* session, int desired_ots) {
    if (!session || session->base_ots_done < session->num_base_ots) return -1;
    if (desired_ots <= 0 || desired_ots > session->num_ots) return -1;

    /* IKNP extension simplified:
     * Use PRG to expand base OT outputs into derived OT messages.
     *
     * For each of the desired_ots, derive a pair of messages from
     * the base OT materials. This simulates the matrix transpose trick:
     *
     * Sender: for each i in [n], T0[i] = PRG(seed_0 || i)
     *                    T1[i] = PRG(seed_1 || i)
     * Receiver: R[i] = T_{choice[i]}[i]
     *
     * In our simplified version, we directly generate messages using
     * seeded labels for each extension index. */

    for (int i = 0; i < desired_ots; i++) {
        if (session->is_sender) {
            /* Sender generates m0, m1 for OT instance i */
            uint64_t seed0 = cp_simple_rand64();
            uint64_t seed1 = cp_simple_rand64();
            WireLabel m0 = wl_seeded_label(seed0);
            WireLabel m1 = wl_seeded_label(seed1);
            session->messages[i].m0 = m0;
            session->messages[i].m1 = m1;
        }
        /* Receiver's end is handled by the choice bits already set */
    }

    return 0;
}

/* =========================================================================
 * L7: Application-Specific OT Helpers for Garbled Circuits
 * ========================================================================= */

OTMessagePair* ot_prepare_wire_labels(const WireEncodingPair* wire_encodings,
                                       int num_wires) {
    if (!wire_encodings || num_wires <= 0) return NULL;

    OTMessagePair* pairs = (OTMessagePair*)calloc(num_wires, sizeof(OTMessagePair));
    if (!pairs) return NULL;

    for (int i = 0; i < num_wires; i++) {
        pairs[i].m0 = wire_encodings[i].enc0.label;
        pairs[i].m1 = wire_encodings[i].enc1.label;
    }

    return pairs;
}

void ot_decode_to_labels(const WireLabel* results,
                          const int* choices,
                          WireEncoding* decoded,
                          int num_wires) {
    if (!results || !choices || !decoded || num_wires <= 0) return;

    for (int i = 0; i < num_wires; i++) {
        wl_copy(&decoded[i].label, &results[i]);
        decoded[i].select_bit = wl_extract_select_bit(&results[i]);
    }
    (void)choices; /* In a full implementation, choices would verify consistency */
}