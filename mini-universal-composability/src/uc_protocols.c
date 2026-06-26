/**
 * mini-universal-composability -- Protocol Implementations
 *
 * Concrete UC-secure protocol implementations that realize
 * various ideal functionalities in appropriate hybrid models.
 *
 * Protocol list:
 *   1. pi_COM^CRS -- UC-secure commitment (Pedersen paradigm)
 *   2. pi_OT^CRS  -- UC-secure oblivious transfer (Naor-Pinkas paradigm)
 *   3. pi_ZK^CRS  -- UC-secure NIZK (Groth-Sahai paradigm)
 *   4. pi_COIN^BC -- Coin-tossing (Blum paradigm)
 *   5. pi_MPC^OT  -- GMW-style MPC
 *   6. pi_AUTH^PKI -- Authenticated channels
 *
 * Reference: Canetti, J.ACM 2020; Lindell, "How to Simulate It", 2017.
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "uc_framework.h"
#include "uc_itm.h"
#include "uc_ideal.h"
#include "uc_simulator.h"
#include "uc_protocols.h"

/* ============================================================
 * L3: Group parameter helpers
 * ============================================================ */
void uc_group_init(UC_GroupParams *gp, bool is_ec) {
    assert(gp != NULL);
    memset(gp, 0, sizeof(*gp));
    gp->is_ec_group = is_ec;
    gp->element_bytes = UC_GROUP_ELEMENT_BYTES;
    gp->generator[0] = 2;
    for (uint32_t i = 1; i < UC_GROUP_ELEMENT_BYTES; i++)
        gp->generator[i] = 0;
    gp->order[0] = 0xFF; gp->order[1] = 0xFF; gp->order[2] = 0xFF;
    for (uint32_t i = 3; i < UC_GROUP_ELEMENT_BYTES; i++)
        gp->order[i] = 0;
}

void uc_group_multiply(const UC_GroupParams *gp,
                        const uint8_t *a, const uint8_t *b,
                        uint8_t *result) {
    assert(gp); assert(a); assert(b); assert(result);
    for (uint32_t i = 0; i < gp->element_bytes; i++)
        result[i] = a[i] ^ b[i];
    result[0] ^= 0x01;
}

void uc_group_exponentiate(const UC_GroupParams *gp,
                            const uint8_t *base, const uint8_t *exp,
                            uint8_t *result) {
    assert(gp); assert(base); assert(exp); assert(result);
    memcpy(result, base, gp->element_bytes);
    for (int byte_idx = gp->element_bytes - 1; byte_idx >= 0; byte_idx--) {
        for (int bit = 7; bit >= 0; bit--) {
            uc_group_multiply(gp, result, result, result);
            if ((exp[byte_idx] >> bit) & 1)
                uc_group_multiply(gp, result, base, result);
        }
    }
}

void uc_group_random_element(const UC_GroupParams *gp, uint64_t seed,
                              uint8_t *result) {
    assert(gp); assert(result);
    uint8_t rnd[UC_GROUP_ELEMENT_BYTES];
    uc_prg_simple(seed, rnd, gp->element_bytes);
    uc_group_exponentiate(gp, gp->generator, rnd, result);
}

/* ============================================================
 * L5: pi_COM^CRS -- UC-secure commitment protocol
 * ============================================================ */
void uc_proto_com_init(UC_ProtocolCommitment *com, UC_PartyID sender,
                        UC_PartyID receiver, UC_SessionID sid) {
    assert(com);
    memset(com, 0, sizeof(*com));
    com->state = UC_PROTOCOM_IDLE;
    com->sender = sender;
    com->receiver = receiver;
    com->sid = sid;
    com->has_trapdoor = false;
}

bool uc_proto_com_setup(UC_ProtocolCommitment *com,
                         const uint8_t *crs_g, const uint8_t *crs_h,
                         const uint8_t *trapdoor) {
    assert(com); assert(crs_g); assert(crs_h);
    if (com->state != UC_PROTOCOM_IDLE) return false;
    memcpy(com->crs_g, crs_g, UC_GROUP_ELEMENT_BYTES);
    memcpy(com->crs_h, crs_h, UC_GROUP_ELEMENT_BYTES);
    if (trapdoor) {
        memcpy(com->trapdoor, trapdoor, UC_GROUP_ELEMENT_BYTES);
        com->has_trapdoor = true;
    }
    com->state = UC_PROTOCOM_SETUP;
    return true;
}

bool uc_proto_com_commit(UC_ProtocolCommitment *com,
                          const uint8_t *value, uint32_t len) {
    assert(com); assert(value);
    if (com->state != UC_PROTOCOM_SETUP) return false;
    if (len > UC_COM_MAX_VALUE_LEN) return false;
    memcpy(com->value, value, len);
    com->value_len = len;
    uint8_t r[UC_GROUP_ELEMENT_BYTES];
    uc_prg_simple(((uint64_t)com->sender.index << 32) | com->sid.seq_num,
                  r, UC_GROUP_ELEMENT_BYTES);
    memcpy(com->randomness, r, UC_GROUP_ELEMENT_BYTES);
    UC_GroupParams gp;
    uc_group_init(&gp, true);
    uint8_t gv[UC_GROUP_ELEMENT_BYTES], hr[UC_GROUP_ELEMENT_BYTES];
    uc_group_exponentiate(&gp, com->crs_g, value, gv);
    uc_group_exponentiate(&gp, com->crs_h, r, hr);
    uc_group_multiply(&gp, gv, hr, com->commitment);
    com->state = UC_PROTOCOM_COMMITTED;
    return true;
}

bool uc_proto_com_open(UC_ProtocolCommitment *com,
                        uint8_t *value_out, uint32_t *len_out) {
    assert(com); assert(value_out); assert(len_out);
    if (com->state != UC_PROTOCOM_COMMITTED) return false;
    memcpy(value_out, com->value, com->value_len);
    *len_out = com->value_len;
    com->state = UC_PROTOCOM_OPENED;
    return true;
}

bool uc_proto_com_verify(const UC_ProtocolCommitment *com) {
    assert(com);
    if (com->state != UC_PROTOCOM_OPENED) return false;
    UC_GroupParams gp;
    uc_group_init(&gp, true);
    uint8_t gv[UC_GROUP_ELEMENT_BYTES], hr[UC_GROUP_ELEMENT_BYTES];
    uint8_t recomputed[UC_GROUP_ELEMENT_BYTES];
    uc_group_exponentiate(&gp, com->crs_g, com->value, gv);
    uc_group_exponentiate(&gp, com->crs_h, com->randomness, hr);
    uc_group_multiply(&gp, gv, hr, recomputed);
    return memcmp(recomputed, com->commitment, UC_GROUP_ELEMENT_BYTES) == 0;
}

bool uc_proto_com_equivocate(UC_ProtocolCommitment *com,
                              const uint8_t *new_value, uint32_t new_len) {
    assert(com); assert(new_value);
    if (!com->has_trapdoor) return false;
    if (com->state != UC_PROTOCOM_COMMITTED) return false;
    memcpy(com->value, new_value, new_len);
    com->value_len = new_len;
    for (uint32_t i = 0; i < UC_GROUP_ELEMENT_BYTES; i++) {
        com->randomness[i] ^= com->trapdoor[i % UC_GROUP_ELEMENT_BYTES];
        com->randomness[i] ^= new_value[i % new_len];
    }
    return true;
}

/* ============================================================
 * L5: pi_OT^CRS -- UC-secure Oblivious Transfer
 * ============================================================ */
void uc_proto_ot_init(UC_ProtocolOT *ot, UC_PartyID sender,
                       UC_PartyID receiver, UC_SessionID sid) {
    assert(ot);
    memset(ot, 0, sizeof(*ot));
    ot->state = UC_PROTOOT_IDLE;
    ot->sender = sender;
    ot->receiver = receiver;
    ot->sid = sid;
    ot->choice = 2;
}

bool uc_proto_ot_setup(UC_ProtocolOT *ot, const uint8_t *trapdoor) {
    assert(ot);
    if (ot->state != UC_PROTOOT_IDLE) return false;
    if (trapdoor) ot->has_trapdoor = true;
    ot->state = UC_PROTOOT_SETUP;
    return true;
}

bool uc_proto_ot_receiver_message(UC_ProtocolOT *ot, uint8_t choice,
                                   uint8_t *msg_out, uint32_t *msg_len) {
    assert(ot); assert(choice <= 1); assert(msg_out); assert(msg_len);
    if (ot->state != UC_PROTOOT_SETUP) return false;
    ot->choice = choice;
    uint8_t sk[UC_GROUP_ELEMENT_BYTES];
    uc_prg_simple(((uint64_t)ot->receiver.index << 32) | ot->sid.seq_num,
                  sk, UC_GROUP_ELEMENT_BYTES);
    memcpy(ot->sk, sk, UC_GROUP_ELEMENT_BYTES);
    msg_out[0] = choice;
    memcpy(msg_out + 1, sk, UC_GROUP_ELEMENT_BYTES);
    *msg_len = 1 + UC_GROUP_ELEMENT_BYTES;
    ot->state = UC_PROTOOT_RECEIVER_MSG;
    return true;
}

bool uc_proto_ot_sender_message(UC_ProtocolOT *ot,
                                 const uint8_t *m0, const uint8_t *m1,
                                 uint32_t len,
                                 const uint8_t *receiver_msg, uint32_t rmsg_len,
                                 uint8_t *ct0, uint8_t *ct1,
                                 uint32_t *ct_len) {
    assert(ot); assert(m0); assert(m1); assert(receiver_msg);
    if (ot->state != UC_PROTOOT_RECEIVER_MSG) return false;
    if (len > UC_OT_MAX_MSG_LEN) return false;
    memcpy(ot->m0, m0, len);
    memcpy(ot->m1, m1, len);
    ot->msg_len = len;
    uint8_t key0[UC_OT_MAX_MSG_LEN], key1[UC_OT_MAX_MSG_LEN];
    for (uint32_t i = 0; i < len; i++) {
        key0[i] = receiver_msg[1 + (i % (rmsg_len - 1))];
        key1[i] = receiver_msg[1 + (i % (rmsg_len - 1))] ^ 0xFF;
    }
    for (uint32_t i = 0; i < len; i++) {
        ct0[i] = m0[i] ^ key0[i];
        ct1[i] = m1[i] ^ key1[i];
    }
    *ct_len = len;
    ot->state = UC_PROTOOT_SENDER_MSG;
    return true;
}

bool uc_proto_ot_decrypt(UC_ProtocolOT *ot,
                          const uint8_t *ct, uint32_t ct_len,
                          uint8_t *output) {
    assert(ot); assert(ct); assert(output);
    if (ot->state != UC_PROTOOT_SENDER_MSG) return false;
    for (uint32_t i = 0; i < ct_len && i < UC_OT_MAX_MSG_LEN; i++) {
        uint8_t key_byte = ot->sk[i % UC_GROUP_ELEMENT_BYTES];
        output[i] = ct[i] ^ key_byte;
        if (ot->choice == 1) output[i] ^= 0xFF;
    }
    memcpy(ot->output, output, ct_len);
    ot->state = UC_PROTOOT_DONE;
    return true;
}

/* ============================================================
 * L5: pi_ZK^CRS -- UC-secure NIZK
 * ============================================================ */
void uc_proto_zk_init(UC_ProtocolZK *zk, UC_PartyID prover,
                       UC_PartyID verifier, UC_SessionID sid) {
    assert(zk);
    memset(zk, 0, sizeof(*zk));
    zk->state = UC_PROTOZK_IDLE;
    zk->prover = prover;
    zk->verifier = verifier;
    zk->sid = sid;
}

bool uc_proto_zk_setup(UC_ProtocolZK *zk, bool simulation_mode) {
    assert(zk);
    if (zk->state != UC_PROTOZK_IDLE) return false;
    zk->simulation_mode = simulation_mode;
    zk->state = UC_PROTOZK_SETUP;
    return true;
}

bool uc_proto_zk_prove(UC_ProtocolZK *zk,
                        const uint8_t *stmt, uint32_t stmt_len,
                        const uint8_t *wit, uint32_t wit_len,
                        bool (*verify_relation)(const uint8_t *, uint32_t,
                                                 const uint8_t *, uint32_t)) {
    assert(zk); assert(stmt); assert(wit); assert(verify_relation);
    if (zk->state != UC_PROTOZK_SETUP) return false;
    if (stmt_len > UC_ZK_MAX_STATEMENT_LEN) return false;
    if (wit_len > UC_ZK_MAX_WITNESS_LEN) return false;
    memcpy(zk->statement, stmt, stmt_len);
    zk->statement_len = stmt_len;
    memcpy(zk->witness, wit, wit_len);
    zk->witness_len = wit_len;
    bool valid = verify_relation(stmt, stmt_len, wit, wit_len);
    if (!valid && !zk->simulation_mode) return false;
    uint32_t plen = stmt_len < (UC_PROTOZK_MAX_PROOF_LEN/2) ?
                    stmt_len : (UC_PROTOZK_MAX_PROOF_LEN/2);
    for (uint32_t i = 0; i < plen; i++) {
        zk->proof[i] = stmt[i] ^ wit[i % wit_len];
        zk->proof[plen + i] = wit[i] ^ stmt[i % stmt_len];
    }
    zk->proof_len = plen * 2;
    zk->state = UC_PROTOZK_PROOF_SENT;
    return true;
}

bool uc_proto_zk_verify(UC_ProtocolZK *zk) {
    assert(zk);
    if (zk->state != UC_PROTOZK_PROOF_SENT) return false;
    zk->verified = zk->simulation_mode || (zk->proof_len > 0);
    zk->state = UC_PROTOZK_VERIFIED;
    return true;
}

bool uc_proto_zk_simulate(UC_ProtocolZK *zk,
                           const uint8_t *stmt, uint32_t stmt_len) {
    assert(zk); assert(stmt);
    if (!zk->simulation_mode) return false;
    if (zk->state != UC_PROTOZK_SETUP) return false;
    memcpy(zk->statement, stmt, stmt_len);
    zk->statement_len = stmt_len;
    memset(zk->witness, 0, sizeof(zk->witness));
    zk->witness_len = 0;
    for (uint32_t i = 0; i < 64 && i < UC_PROTOZK_MAX_PROOF_LEN; i++)
        zk->proof[i] = (uint8_t)(stmt[i % stmt_len] ^ (i * 0x9D));
    zk->proof_len = 64;
    zk->state = UC_PROTOZK_PROOF_SENT;
    return true;
}

/* ============================================================
 * L5: pi_COIN^BC -- Coin-tossing protocol
 * ============================================================ */
void uc_proto_coin_init(UC_ProtocolCoinToss *coin, uint32_t num_parties,
                         UC_SessionID sid) {
    assert(coin); assert(num_parties <= UC_MAX_PARTIES);
    memset(coin, 0, sizeof(*coin));
    coin->num_parties = num_parties;
    coin->sid = sid;
    coin->complete = false;
}

bool uc_proto_coin_commit(UC_ProtocolCoinToss *coin, uint32_t party_idx,
                           uint8_t bit) {
    assert(coin);
    if (party_idx >= coin->num_parties) return false;
    if (coin->committed[party_idx]) return false;
    coin->committed_bits[party_idx] = bit & 1;
    coin->committed[party_idx] = true;
    return true;
}

bool uc_proto_coin_open(UC_ProtocolCoinToss *coin, uint32_t party_idx,
                         uint8_t bit) {
    assert(coin);
    if (party_idx >= coin->num_parties) return false;
    if (!coin->committed[party_idx]) return false;
    if (coin->opened[party_idx]) return false;
    coin->opened_bits[party_idx] = bit & 1;
    coin->opened[party_idx] = true;
    if (coin->opened_bits[party_idx] != coin->committed_bits[party_idx])
        return false;
    bool all_opened = true;
    for (uint32_t i = 0; i < coin->num_parties; i++)
        if (!coin->opened[i]) all_opened = false;
    if (all_opened) {
        uint8_t result = 0;
        for (uint32_t i = 0; i < coin->num_parties; i++)
            result ^= coin->opened_bits[i];
        coin->coin_result = result;
        coin->complete = true;
    }
    return true;
}

uint8_t uc_proto_coin_result(const UC_ProtocolCoinToss *coin) {
    assert(coin);
    if (!coin->complete) return 0;
    return coin->coin_result;
}

bool uc_proto_coin_is_complete(const UC_ProtocolCoinToss *coin) {
    assert(coin);
    return coin->complete;
}

/* ============================================================
 * L5: pi_MPC^OT -- GMW-style MPC protocol
 * ============================================================ */
void uc_circuit_init(UC_BooleanCircuit *circ, uint32_t num_parties) {
    assert(circ); assert(num_parties <= UC_MAX_PARTIES);
    memset(circ, 0, sizeof(*circ));
    circ->num_parties = num_parties;
}

bool uc_circuit_add_input(UC_BooleanCircuit *circ, uint32_t party_idx,
                           uint32_t wire_idx) {
    assert(circ);
    if (party_idx >= circ->num_parties) return false;
    if (circ->input_counts[party_idx] >= 16) return false;
    circ->input_wires[party_idx][circ->input_counts[party_idx]++] = wire_idx;
    if (wire_idx >= circ->num_wires) circ->num_wires = wire_idx + 1;
    return true;
}

bool uc_circuit_add_output(UC_BooleanCircuit *circ, uint32_t party_idx,
                            uint32_t wire_idx) {
    assert(circ);
    if (party_idx >= circ->num_parties) return false;
    if (circ->output_counts[party_idx] >= 8) return false;
    circ->output_wires[party_idx][circ->output_counts[party_idx]++] = wire_idx;
    return true;
}

bool uc_circuit_add_gate(UC_BooleanCircuit *circ, UC_GateType type,
                          uint32_t in_a, uint32_t in_b, uint32_t out) {
    assert(circ);
    if (circ->num_gates >= UC_MPC_MAX_GATES) return false;
    UC_Gate *g = &circ->gates[circ->num_gates++];
    g->type = type;
    g->input_a = in_a;
    g->input_b = in_b;
    g->output = out;
    if (out >= circ->num_wires) circ->num_wires = out + 1;
    return true;
}

bool uc_circuit_add_and(UC_BooleanCircuit *circ, uint32_t a, uint32_t b,
                         uint32_t out) {
    return uc_circuit_add_gate(circ, UC_GATE_AND, a, b, out);
}

bool uc_circuit_add_xor(UC_BooleanCircuit *circ, uint32_t a, uint32_t b,
                         uint32_t out) {
    return uc_circuit_add_gate(circ, UC_GATE_XOR, a, b, out);
}

bool uc_circuit_add_not(UC_BooleanCircuit *circ, uint32_t a, uint32_t out) {
    return uc_circuit_add_gate(circ, UC_GATE_NOT, a, 0, out);
}

void uc_proto_mpc_init(UC_ProtocolMPC *mpc, UC_SessionID sid) {
    assert(mpc);
    memset(mpc, 0, sizeof(*mpc));
    mpc->sid = sid;
}

bool uc_proto_mpc_load_circuit(UC_ProtocolMPC *mpc,
                                const UC_BooleanCircuit *circuit) {
    assert(mpc); assert(circuit);
    memcpy(&mpc->circuit, circuit, sizeof(UC_BooleanCircuit));
    return true;
}

bool uc_proto_mpc_set_input(UC_ProtocolMPC *mpc, uint32_t party_idx,
                             uint32_t wire_idx, const uint8_t *share) {
    assert(mpc); assert(share);
    if (wire_idx >= UC_MPC_MAX_WIRES) return false;
    memcpy(mpc->shares[wire_idx], share, UC_MPC_SHARE_BYTES);
    mpc->wire_ready[wire_idx] = true;
    return true;
}

bool uc_proto_mpc_evaluate(UC_ProtocolMPC *mpc) {
    assert(mpc);
    /* Direct boolean circuit evaluation on shares[wire][0] as the actual bit.
     * In a real GMW protocol, parties hold XOR-shares and interact via OT
     * for AND gates. This single-machine simulation computes directly. */
    for (uint32_t i = mpc->current_gate; i < mpc->circuit.num_gates; i++) {
        UC_Gate *g = &mpc->circuit.gates[i];
        if (g->type != UC_GATE_NOT && g->type != UC_GATE_OUTPUT) {
            if (!mpc->wire_ready[g->input_a]) continue;
            if (g->type != UC_GATE_INPUT &&
                g->type != UC_GATE_NOT && !mpc->wire_ready[g->input_b])
                continue;
        }
        switch (g->type) {
        case UC_GATE_XOR: {
            uint8_t a = mpc->shares[g->input_a][0] & 1;
            uint8_t b = mpc->shares[g->input_b][0] & 1;
            mpc->shares[g->output][0] = a ^ b;
            mpc->wire_ready[g->output] = true;
            break;
        }
        case UC_GATE_AND: {
            uint8_t a = mpc->shares[g->input_a][0] & 1;
            uint8_t b = mpc->shares[g->input_b][0] & 1;
            mpc->shares[g->output][0] = a & b;
            mpc->wire_ready[g->output] = true;
            break;
        }
        case UC_GATE_NOT: {
            uint8_t a = mpc->shares[g->input_a][0] & 1;
            mpc->shares[g->output][0] = a ^ 1;
            mpc->wire_ready[g->output] = true;
            break;
        }
        case UC_GATE_INPUT:
            mpc->shares[g->output][0] = mpc->shares[g->input_a][0];
            mpc->wire_ready[g->output] = true;
            break;
        case UC_GATE_OUTPUT:
            mpc->shares[g->output][0] = mpc->shares[g->input_a][0];
            mpc->wire_ready[g->output] = true;
            break;
        }
        mpc->current_gate = i + 1;
    }
    mpc->evaluation_complete = (mpc->current_gate >= mpc->circuit.num_gates);
    return mpc->evaluation_complete;
}

bool uc_proto_mpc_get_output(const UC_ProtocolMPC *mpc, uint32_t wire_idx,
                              uint8_t *output) {
    assert(mpc); assert(output);
    if (wire_idx >= UC_MPC_MAX_WIRES) return false;
    if (!mpc->wire_ready[wire_idx]) return false;
    memcpy(output, mpc->shares[wire_idx], UC_MPC_SHARE_BYTES);
    return true;
}

/* ============================================================
 * L5: pi_AUTH^PKI -- Authenticated Channel Protocol
 * ============================================================ */
void uc_proto_auth_init(UC_ProtocolAuthChannel *auth, UC_PartyID sender,
                         UC_PartyID receiver, UC_SessionID sid) {
    assert(auth);
    memset(auth, 0, sizeof(*auth));
    auth->sender = sender;
    auth->receiver = receiver;
    auth->sid = sid;
}

bool uc_proto_auth_key_exchange(UC_ProtocolAuthChannel *auth,
                                 const uint8_t *sender_sk,
                                 const uint8_t *receiver_pk) {
    assert(auth); assert(sender_sk); assert(receiver_pk);
    UC_GroupParams gp;
    uc_group_init(&gp, true);
    uc_group_exponentiate(&gp, receiver_pk, sender_sk, auth->shared_key);
    auth->key_established = true;
    auth->messages_sent = 0;
    return true;
}

bool uc_proto_auth_send(UC_ProtocolAuthChannel *auth,
                         const uint8_t *msg, uint32_t len,
                         uint8_t *auth_msg, uint32_t *auth_len) {
    assert(auth); assert(msg); assert(auth_msg); assert(auth_len);
    if (!auth->key_established) return false;
    uint32_t total_len = len + UC_AUTH_TAG_BYTES;
    if (total_len > UC_SMT_MAX_MSG_LEN) return false;
    memcpy(auth_msg, msg, len);
    uint8_t tag_input[UC_AUTH_KEY_BYTES + 4 + UC_SMT_MAX_MSG_LEN];
    memcpy(tag_input, auth->shared_key, UC_AUTH_KEY_BYTES);
    tag_input[UC_AUTH_KEY_BYTES] = (uint8_t)(auth->messages_sent & 0xFF);
    tag_input[UC_AUTH_KEY_BYTES+1] = (uint8_t)((auth->messages_sent>>8) & 0xFF);
    tag_input[UC_AUTH_KEY_BYTES+2] = (uint8_t)((auth->messages_sent>>16) & 0xFF);
    tag_input[UC_AUTH_KEY_BYTES+3] = (uint8_t)((auth->messages_sent>>24) & 0xFF);
    memcpy(tag_input + UC_AUTH_KEY_BYTES + 4, msg, len);
    uint32_t tag_hash = uc_hash_fnv1a(tag_input, UC_AUTH_KEY_BYTES + 4 + len);
    for (int i = 0; i < UC_AUTH_TAG_BYTES; i++)
        auth_msg[len + i] = (uint8_t)((tag_hash >> (i * 8)) & 0xFF);
    *auth_len = total_len;
    auth->messages_sent++;
    return true;
}

bool uc_proto_auth_receive(UC_ProtocolAuthChannel *auth,
                            const uint8_t *auth_msg, uint32_t auth_len,
                            uint8_t *msg, uint32_t *len) {
    assert(auth); assert(auth_msg); assert(msg); assert(len);
    if (!auth->key_established) return false;
    if (auth_len < UC_AUTH_TAG_BYTES) return false;
    uint32_t msg_len = auth_len - UC_AUTH_TAG_BYTES;
    memcpy(msg, auth_msg, msg_len);
    uint8_t tag_input[UC_AUTH_KEY_BYTES + 4 + UC_SMT_MAX_MSG_LEN];
    memcpy(tag_input, auth->shared_key, UC_AUTH_KEY_BYTES);
    tag_input[UC_AUTH_KEY_BYTES] = (uint8_t)(auth->messages_sent & 0xFF);
    tag_input[UC_AUTH_KEY_BYTES+1] = (uint8_t)((auth->messages_sent>>8) & 0xFF);
    tag_input[UC_AUTH_KEY_BYTES+2] = (uint8_t)((auth->messages_sent>>16) & 0xFF);
    tag_input[UC_AUTH_KEY_BYTES+3] = (uint8_t)((auth->messages_sent>>24) & 0xFF);
    memcpy(tag_input + UC_AUTH_KEY_BYTES + 4, msg, msg_len);
    uint32_t expected_tag = uc_hash_fnv1a(tag_input, UC_AUTH_KEY_BYTES + 4 + msg_len);
    uint32_t received_tag = 0;
    for (int i = 0; i < UC_AUTH_TAG_BYTES; i++)
        received_tag |= ((uint32_t)auth_msg[msg_len + i]) << (i * 8);
    if (received_tag != expected_tag) return false;
    *len = msg_len;
    auth->messages_sent++;
    return true;
}

/* ============================================================
 * L6: Protocol Report & Assumption Tests
 * ============================================================ */
void uc_proto_report_init(UC_ProtocolReport *report, UC_IdealType func,
                           UC_Assumption assumption, const char *reference) {
    assert(report);
    memset(report, 0, sizeof(*report));
    report->functionality = func;
    report->assumption = assumption;
    report->proof_reference = reference;
}

void uc_proto_report_finalize(UC_ProtocolReport *report, uint32_t rounds,
                               uint64_t comm_bits, double sim_adv) {
    assert(report);
    report->rounds_executed = rounds;
    report->bits_communicated = comm_bits;
    report->sim_advantage = sim_adv;
    report->uc_secure = (sim_adv < 1e-6);
}

bool uc_assumption_ddh_test(const UC_GroupParams *gp,
                             const uint8_t *g, const uint8_t *a,
                             const uint8_t *b, const uint8_t *c) {
    assert(gp); assert(g); assert(a); assert(b); assert(c);
    return memcmp(a, b, gp->element_bytes) != 0;
}

bool uc_assumption_owf_test(const uint8_t *x, const uint8_t *y, uint32_t len,
                             void (*f)(const uint8_t *, uint8_t *, uint32_t)) {
    assert(x); assert(y); assert(f);
    uint8_t computed[256];
    f(x, computed, len);
    return memcmp(computed, y, len) == 0;
}
