/**
 * mini-universal-composability -- Ideal Functionalities Implementation
 *
 * Implements the core ideal functionalities of the UC framework:
 * F_CRS (Common Reference String), F_OT (Oblivious Transfer),
 * F_Com (Commitment), F_ZK (Zero-Knowledge), F_BC (Broadcast),
 * F_SMT (Secure Message Transmission), F_CP (Certified Public Key),
 * F_COIN (Coin-tossing), F_MPC (General MPC).
 *
 * Each ideal functionality acts as a trusted third party that:
 *   1. Receives inputs from parties
 *   2. Performs the computation honestly
 *   3. Returns outputs to parties
 *   4. Optionally leaks information to the adversary (simulator)
 *
 * Reference: Canetti, J.ACM 2020, S4-S5.
 * Course mapping: Princeton COS 551, Stanford CS355, ETH 263-4650
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "uc_framework.h"
#include "uc_itm.h"
#include "uc_ideal.h"

/* ---- Utility: Generic wrapper init ---- */
void uc_ideal_init(UC_IdealFunctionality *f, UC_IdealType type,
                    UC_SessionID sid) {
    assert(f != NULL);
    memset(f, 0, sizeof(*f));
    f->type = type;
    f->sid = sid;
    f->invoked = false;
    switch (type) {
    case UC_IDEAL_CRS:  uc_crs_init(&f->func.crs, sid); break;
    case UC_IDEAL_OT:   /* requires caller to set participants */ break;
    case UC_IDEAL_COM:  /* requires caller to set participants */ break;
    case UC_IDEAL_ZK:   /* requires caller to set participants */ break;
    case UC_IDEAL_BC:   /* requires caller to configure */ break;
    case UC_IDEAL_MPC:  /* requires caller to configure */ break;
    default: break;
    }
}

void uc_ideal_reset(UC_IdealFunctionality *f) {
    assert(f != NULL);
    UC_IdealType saved_type = f->type;
    UC_SessionID saved_sid = f->sid;
    uc_ideal_init(f, saved_type, saved_sid);
}

UC_IdealType uc_ideal_get_type(const UC_IdealFunctionality *f) {
    assert(f != NULL);
    return f->type;
}

/* ============================================================
 * F_CRS: Common Reference String
 * ============================================================ */
void uc_crs_init(UC_IdealCRS *crs, UC_SessionID sid) {
    assert(crs != NULL);
    memset(crs, 0, sizeof(*crs));
    crs->sid = sid;
    crs->generated = false;
    crs->num_parties = 0;
}

void uc_crs_generate(UC_IdealCRS *crs, uint64_t seed) {
    assert(crs != NULL);
    crs->crs_len = UC_CRS_MAX_LENGTH;
    uc_prg_simple(seed, crs->crs_value, crs->crs_len);
    crs->generated = true;
}

bool uc_crs_get(UC_IdealCRS *crs, uint8_t *out, uint32_t *len) {
    assert(crs != NULL);
    assert(out != NULL);
    assert(len != NULL);
    if (!crs->generated) return false;
    memcpy(out, crs->crs_value, crs->crs_len);
    *len = crs->crs_len;
    return true;
}

bool uc_crs_is_delivered(const UC_IdealCRS *crs, uint32_t party_index) {
    assert(crs != NULL);
    if (party_index >= UC_MAX_PARTIES) return false;
    return crs->delivered[party_index];
}

void uc_crs_mark_delivered(UC_IdealCRS *crs, uint32_t party_index) {
    assert(crs != NULL);
    if (party_index < UC_MAX_PARTIES) crs->delivered[party_index] = true;
}

void uc_crs_register_party(UC_IdealCRS *crs) {
    assert(crs != NULL);
    if (crs->num_parties < UC_MAX_PARTIES) crs->num_parties++;
}

uint32_t uc_crs_party_count(const UC_IdealCRS *crs) {
    assert(crs != NULL);
    return crs->num_parties;
}

/* ============================================================
 * F_OT: Oblivious Transfer (1-out-of-2)
 * ============================================================ */
void uc_ot_init(UC_IdealOT *ot, UC_PartyID sender, UC_PartyID receiver,
                UC_SessionID sid) {
    assert(ot != NULL);
    memset(ot, 0, sizeof(*ot));
    ot->sender_pid = sender;
    ot->receiver_pid = receiver;
    ot->sid = sid;
    ot->choice = 2; /* Invalid choice */
}

bool uc_ot_sender_input(UC_IdealOT *ot, const uint8_t *m0,
                         const uint8_t *m1, uint32_t len) {
    assert(ot != NULL);
    assert(m0 != NULL);
    assert(m1 != NULL);
    assert(len <= UC_OT_MAX_MSG_LEN);
    memcpy(ot->m0, m0, len);
    memcpy(ot->m1, m1, len);
    ot->msg_len = len;
    ot->sender_input_ready = true;
    return true;
}

bool uc_ot_receiver_input(UC_IdealOT *ot, uint8_t choice) {
    assert(ot != NULL);
    assert(choice == 0 || choice == 1);
    ot->choice = choice;
    ot->receiver_input_ready = true;
    return true;
}

bool uc_ot_deliver(UC_IdealOT *ot, uint8_t *output) {
    assert(ot != NULL);
    assert(output != NULL);
    if (!ot->sender_input_ready || !ot->receiver_input_ready) return false;
    if (ot->choice == 0) {
        memcpy(output, ot->m0, ot->msg_len);
    } else if (ot->choice == 1) {
        memcpy(output, ot->m1, ot->msg_len);
    } else return false;
    ot->output_delivered = true;
    return true;
}

bool uc_ot_is_complete(const UC_IdealOT *ot) {
    assert(ot != NULL);
    return ot->output_delivered;
}

/* ============================================================
 * F_Com: Commitment
 * ============================================================ */
void uc_com_init(UC_IdealCommitment *com, UC_PartyID sender,
                  UC_PartyID receiver, UC_SessionID sid) {
    assert(com != NULL);
    memset(com, 0, sizeof(*com));
    com->sender_pid = sender;
    com->receiver_pid = receiver;
    com->sid = sid;
    com->phase = UC_COM_IDLE;
}

bool uc_com_commit(UC_IdealCommitment *com, const uint8_t *value,
                    uint32_t len) {
    assert(com != NULL);
    assert(value != NULL);
    assert(len <= UC_COM_MAX_VALUE_LEN);
    if (com->phase != UC_COM_IDLE) return false;
    memcpy(com->value, value, len);
    com->value_len = len;
    com->sender_input_ready = true;
    com->phase = UC_COM_COMMITTED;
    return true;
}

bool uc_com_open(UC_IdealCommitment *com, uint8_t *value_out,
                  uint32_t *len_out) {
    assert(com != NULL);
    assert(value_out != NULL);
    assert(len_out != NULL);
    if (com->phase != UC_COM_COMMITTED) return false;
    memcpy(value_out, com->value, com->value_len);
    *len_out = com->value_len;
    com->phase = UC_COM_OPENED;
    return true;
}

bool uc_com_is_committed(const UC_IdealCommitment *com) {
    assert(com != NULL);
    return com->phase == UC_COM_COMMITTED;
}

UC_ComPhase uc_com_get_phase(const UC_IdealCommitment *com) {
    assert(com != NULL);
    return com->phase;
}

/* ============================================================
 * F_ZK: Zero-Knowledge Proof
 * ============================================================ */
void uc_zk_init(UC_IdealZK *zk, UC_PartyID prover, UC_PartyID verifier,
                UC_SessionID sid) {
    assert(zk != NULL);
    memset(zk, 0, sizeof(*zk));
    zk->prover_pid = prover;
    zk->verifier_pid = verifier;
    zk->sid = sid;
}

bool uc_zk_prove(UC_IdealZK *zk, const uint8_t *statement, uint32_t stmt_len,
                 const uint8_t *witness, uint32_t wit_len,
                 bool (*relation)(const uint8_t *, uint32_t,
                                  const uint8_t *, uint32_t)) {
    assert(zk != NULL);
    assert(statement != NULL);
    assert(witness != NULL);
    assert(relation != NULL);
    assert(stmt_len <= UC_ZK_MAX_STATEMENT_LEN);
    assert(wit_len <= UC_ZK_MAX_WITNESS_LEN);

    memcpy(zk->statement, statement, stmt_len);
    zk->statement_len = stmt_len;
    memcpy(zk->witness, witness, wit_len);
    zk->witness_len = wit_len;

    /* F_ZK verifies the relation */
    zk->relation_result = relation(statement, stmt_len, witness, wit_len);
    zk->prover_input_ready = true;
    zk->output_delivered = true;
    return true;
}

bool uc_zk_get_result(const UC_IdealZK *zk, bool *result) {
    assert(zk != NULL);
    assert(result != NULL);
    if (!zk->output_delivered) return false;
    *result = zk->relation_result;
    return true;
}

/* ============================================================
 * F_BC: Broadcast
 * ============================================================ */
void uc_bc_init(UC_IdealBroadcast *bc, UC_PartyID sender,
                uint32_t num_parties, UC_SessionID sid) {
    assert(bc != NULL);
    assert(num_parties <= UC_MAX_PARTIES);
    memset(bc, 0, sizeof(*bc));
    bc->sender_pid = sender;
    bc->num_parties = num_parties;
    bc->sid = sid;
}

bool uc_bc_send(UC_IdealBroadcast *bc, const uint8_t *msg, uint32_t len) {
    assert(bc != NULL);
    assert(msg != NULL);
    assert(len <= UC_BC_MAX_MSG_LEN);
    memcpy(bc->message, msg, len);
    bc->msg_len = len;
    bc->sender_input_ready = true;
    /* Deliver to all parties immediately */
    for (uint32_t i = 0; i < bc->num_parties; i++) bc->delivered[i] = true;
    return true;
}

bool uc_bc_deliver_to(UC_IdealBroadcast *bc, uint32_t party_index,
                       uint8_t *msg, uint32_t *len) {
    assert(bc != NULL);
    assert(msg != NULL);
    assert(len != NULL);
    if (party_index >= bc->num_parties || !bc->delivered[party_index])
        return false;
    memcpy(msg, bc->message, bc->msg_len);
    *len = bc->msg_len;
    return true;
}

bool uc_bc_all_delivered(const UC_IdealBroadcast *bc) {
    assert(bc != NULL);
    for (uint32_t i = 0; i < bc->num_parties; i++)
        if (!bc->delivered[i]) return false;
    return true;
}

/* ============================================================
 * F_SMT: Secure Message Transmission
 * ============================================================ */
void uc_smt_init(UC_IdealSMT *smt, UC_PartyID sender, UC_PartyID receiver,
                  UC_SessionID sid) {
    assert(smt != NULL);
    memset(smt, 0, sizeof(*smt));
    smt->sender_pid = sender;
    smt->receiver_pid = receiver;
    smt->sid = sid;
}

bool uc_smt_send(UC_IdealSMT *smt, const uint8_t *msg, uint32_t len) {
    assert(smt != NULL);
    assert(msg != NULL);
    assert(len <= UC_SMT_MAX_MSG_LEN);
    memcpy(smt->message, msg, len);
    smt->msg_len = len;
    smt->delivered = true;
    return true;
}

bool uc_smt_receive(UC_IdealSMT *smt, uint8_t *msg, uint32_t *len) {
    assert(smt != NULL);
    assert(msg != NULL);
    assert(len != NULL);
    if (!smt->delivered) return false;
    memcpy(msg, smt->message, smt->msg_len);
    *len = smt->msg_len;
    return true;
}

/* ============================================================
 * F_CP: Certified Public Key
 * ============================================================ */
void uc_cp_init(UC_IdealCertifiedKey *cp, UC_PartyID owner,
                UC_SessionID sid) {
    assert(cp != NULL);
    memset(cp, 0, sizeof(*cp));
    cp->owner = owner;
    cp->sid = sid;
}

bool uc_cp_register(UC_IdealCertifiedKey *cp, const uint8_t *pk,
                     uint32_t len) {
    assert(cp != NULL);
    assert(pk != NULL);
    assert(len <= UC_CP_MAX_KEY_LEN);
    memcpy(cp->public_key, pk, len);
    cp->key_len = len;
    cp->certified = true;
    return true;
}

bool uc_cp_retrieve(const UC_IdealCertifiedKey *cp, uint8_t *pk,
                     uint32_t *len) {
    assert(cp != NULL);
    assert(pk != NULL);
    assert(len != NULL);
    if (!cp->certified) return false;
    memcpy(pk, cp->public_key, cp->key_len);
    *len = cp->key_len;
    return true;
}

/* ============================================================
 * F_COIN: Coin-tossing
 * ============================================================ */
void uc_coin_init(UC_IdealCoin *coin, uint32_t num_parties,
                   UC_SessionID sid) {
    assert(coin != NULL);
    assert(num_parties <= UC_COIN_MAX_PARTIES);
    memset(coin, 0, sizeof(*coin));
    coin->num_parties = num_parties;
    coin->sid = sid;
}

bool uc_coin_invoke(UC_IdealCoin *coin, uint32_t party_index) {
    assert(coin != NULL);
    if (party_index >= coin->num_parties) return false;
    coin->parties_ready[party_index] = true;

    /* Check if all parties invoked */
    bool all_ready = true;
    for (uint32_t i = 0; i < coin->num_parties; i++)
        if (!coin->parties_ready[i]) all_ready = false;

    if (all_ready && !coin->generated) {
        /* Toss the coin: use hash of all party indices as entropy */
        uint32_t seed = 0;
        for (uint32_t i = 0; i < coin->num_parties; i++)
            seed ^= (i * 0x9E3779B9);
        coin->coin_value = (uint8_t)(seed & 1);
        coin->generated = true;
    }
    return true;
}

bool uc_coin_get(UC_IdealCoin *coin, uint8_t *value) {
    assert(coin != NULL);
    assert(value != NULL);
    if (!coin->generated) return false;
    *value = coin->coin_value;
    return true;
}

/* ============================================================
 * F_MPC: General Secure Multi-party Computation
 * ============================================================ */
void uc_mpc_init(UC_IdealMPC *mpc, uint32_t num_parties, UC_SessionID sid,
                 void (*func)(const uint8_t **, const uint32_t *,
                              uint8_t **, uint32_t *, uint32_t)) {
    assert(mpc != NULL);
    assert(num_parties <= UC_MAX_PARTIES);
    assert(func != NULL);
    memset(mpc, 0, sizeof(*mpc));
    mpc->num_parties = num_parties;
    mpc->sid = sid;
    mpc->function = func;
}

bool uc_mpc_submit_input(UC_IdealMPC *mpc, uint32_t party_index,
                          const uint8_t *input, uint32_t len) {
    assert(mpc != NULL);
    assert(input != NULL);
    if (party_index >= mpc->num_parties) return false;
    if (len > UC_MPC_MAX_INPUT_LEN) return false;
    memcpy(mpc->inputs[party_index], input, len);
    mpc->input_len[party_index] = len;
    mpc->input_ready[party_index] = true;
    return true;
}

bool uc_mpc_all_ready(const UC_IdealMPC *mpc) {
    assert(mpc != NULL);
    for (uint32_t i = 0; i < mpc->num_parties; i++)
        if (!mpc->input_ready[i]) return false;
    return true;
}

bool uc_mpc_compute(UC_IdealMPC *mpc) {
    assert(mpc != NULL);
    if (!uc_mpc_all_ready(mpc)) return false;

    const uint8_t *inputs[UC_MAX_PARTIES];
    uint8_t *outputs[UC_MAX_PARTIES];
    uint8_t out_bufs[UC_MAX_PARTIES][UC_MPC_MAX_OUTPUT_LEN];

    for (uint32_t i = 0; i < mpc->num_parties; i++) {
        inputs[i] = mpc->inputs[i];
        outputs[i] = out_bufs[i];
    }

    mpc->function(inputs, mpc->input_len, outputs, mpc->output_len,
                  mpc->num_parties);

    for (uint32_t i = 0; i < mpc->num_parties; i++) {
        uint32_t olen = mpc->output_len[i];
        if (olen > UC_MPC_MAX_OUTPUT_LEN) olen = UC_MPC_MAX_OUTPUT_LEN;
        memcpy(mpc->outputs[i], out_bufs[i], olen);
        mpc->output_delivered[i] = true;
    }
    return true;
}

bool uc_mpc_get_output(const UC_IdealMPC *mpc, uint32_t party_index,
                        uint8_t *output, uint32_t *len) {
    assert(mpc != NULL);
    assert(output != NULL);
    assert(len != NULL);
    if (party_index >= mpc->num_parties) return false;
    if (!mpc->output_delivered[party_index]) return false;
    memcpy(output, mpc->outputs[party_index], mpc->output_len[party_index]);
    *len = mpc->output_len[party_index];
    return true;
}

bool uc_mpc_all_delivered(const UC_IdealMPC *mpc) {
    assert(mpc != NULL);
    for (uint32_t i = 0; i < mpc->num_parties; i++)
        if (!mpc->output_delivered[i]) return false;
    return true;
}

/* ---- Generic ideal functionality interface ---- */
bool uc_ideal_activate(UC_IdealFunctionality *f, const UC_Message *msg,
                        UC_Message *resp) {
    assert(f != NULL);
    assert(msg != NULL);
    assert(resp != NULL);
    f->invoked = true;

    /* Dispatch based on functionality type.
     * In full implementation, F parses msg and executes the
     * appropriate operation. For simplicity, we delegate to
     * the specific F's state machine. */
    memset(resp, 0, sizeof(*resp));
    resp->type = UC_MSG_IDEAL_RECV;
    resp->sid = f->sid;
    resp->receiver = msg->sender; /* reply to caller */
    return true;
}

bool uc_ideal_is_complete(const UC_IdealFunctionality *f) {
    assert(f != NULL);
    switch (f->type) {
    case UC_IDEAL_OT:  return uc_ot_is_complete(&f->func.ot);
    case UC_IDEAL_COM: return f->func.com.phase == UC_COM_OPENED;
    case UC_IDEAL_ZK:  return f->func.zk.output_delivered;
    case UC_IDEAL_BC:  return uc_bc_all_delivered(&f->func.bc);
    case UC_IDEAL_SMT: return f->func.smt.delivered;
    case UC_IDEAL_MPC: return uc_mpc_all_delivered(&f->func.mpc);
    case UC_IDEAL_CP:  return f->func.cp.certified;
    case UC_IDEAL_COIN:return f->func.coin.generated;
    case UC_IDEAL_CRS: return f->func.crs.generated;
    default: return false;
    }
}

void uc_ideal_debug_print(const UC_IdealFunctionality *f) {
    if (!f) return;
    printf("[IDEAL] type=%d invoked=%d complete=%d\n",
           (int)f->type, (int)f->invoked,
           (int)uc_ideal_is_complete(f));
}
