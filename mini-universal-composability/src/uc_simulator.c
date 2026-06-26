/**
 * mini-universal-composability -- Simulator Implementation
 *
 * Implements the simulator S: the ideal-world adversary. In UC,
 * security is proven by constructing a simulator that translates
 * between the real and ideal worlds:
 *
 *   Real world:  EXEC[pi, A, Z]
 *   Ideal world: EXEC[phi, S, Z]
 *
 * S interacts with the ideal functionality F and internally runs
 * a copy of the real-world adversary A. S must produce a view for
 * Z that is indistinguishable from the real execution.
 *
 * Key techniques:
 *   - Black-box simulation: S uses A as oracle
 *   - Rewinding: S resets A's state for extraction
 *   - Straight-line: no rewinding (stronger, uses trapdoors)
 *   - Dummy adversary theorem: security against dummy A => security for all A
 *
 * Reference: Canetti, J.ACM 2020, S6; Lindell, "How to Simulate It", 2017.
 * Course mapping: Princeton COS 551, Stanford CS355, ETH 263-4650
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "uc_framework.h"
#include "uc_itm.h"
#include "uc_ideal.h"
#include "uc_simulator.h"

/* ---- L1: Simulator lifecycle ---- */
void uc_simulator_init(UC_Simulator *sim, UC_PartyID pid, UC_SessionID sid,
                       UC_IdealType target, UC_SimulatorMode mode) {
    assert(sim != NULL);
    memset(sim, 0, sizeof(*sim));
    sim->identity = pid;
    sim->session = sid;
    sim->mode = mode;
    sim->target_functionality = target;
    sim->adversary_initialized = false;
    sim->transcript_len = 0;
    sim->msgs_to_ideal = 0;
    sim->msgs_from_ideal = 0;
    sim->num_corruptions = 0;
    sim->total_sim_steps = 0;
    sim->extraction_successful = false;
    sim->simulation_quality = 1.0;
    uc_tape_init(&sim->random_tape,
                 ((uint64_t)pid.index << 32) ^ (uint64_t)sid.seq_num);
}

void uc_simulator_reset(UC_Simulator *sim) {
    assert(sim != NULL);
    UC_PartyID pid = sim->identity;
    UC_SessionID sid = sim->session;
    UC_IdealType target = sim->target_functionality;
    UC_SimulatorMode mode = sim->mode;
    uc_simulator_init(sim, pid, sid, target, mode);
}

void uc_simulator_set_adversary(UC_Simulator *sim, UC_PartyID adv_pid) {
    assert(sim != NULL);
    uc_itm_init(&sim->internal_adversary, adv_pid, sim->session);
    sim->adversary_initialized = true;
}

/* ---- L1: Message processing ---- */
bool uc_simulator_feed_message(UC_Simulator *sim, const UC_Message *msg,
                               UC_Message *resp) {
    assert(sim != NULL);
    assert(msg != NULL);
    assert(resp != NULL);

    memset(resp, 0, sizeof(*resp));
    sim->total_sim_steps++;

    /* Store in transcript */
    if (sim->transcript_len < UC_MAX_ROUNDS) {
        sim->transcript[sim->transcript_len++] = *msg;
    }

    /* Simulator logic: forward to internal adversary or respond directly.
     * In black-box mode, every message goes through A. */
    if (sim->adversary_initialized && sim->mode == UC_SIM_BLACKBOX) {
        uc_itm_feed_input(&sim->internal_adversary, msg);
        uc_itm_run(&sim->internal_adversary);
        if (uc_itm_get_output(&sim->internal_adversary, resp)) {
            sim->msgs_from_ideal++;
            return true;
        }
    }

    /* Default: echo-type response for testing */
    *resp = *msg;
    resp->type = UC_MSG_ADVERSARY;
    resp->sender = sim->identity;
    sim->msgs_from_ideal++;
    return true;
}

bool uc_simulator_feed_from_ideal(UC_Simulator *sim, const UC_Message *msg,
                                   UC_Message *resp) {
    assert(sim != NULL);
    assert(msg != NULL);
    assert(resp != NULL);

    memset(resp, 0, sizeof(*resp));
    sim->msgs_to_ideal++;

    /* Forward to internal adversary to produce response */
    if (sim->adversary_initialized) {
        uc_itm_feed_input(&sim->internal_adversary, msg);
        uc_itm_run(&sim->internal_adversary);
        if (uc_itm_get_output(&sim->internal_adversary, resp)) return true;
    }

    /* Default: acknowledge */
    resp->type = UC_MSG_IDEAL_SEND;
    resp->sid = msg->sid;
    resp->sender = sim->identity;
    return true;
}

void uc_simulator_output_view(UC_Simulator *sim, UC_View *view) {
    assert(sim != NULL);
    assert(view != NULL);
    memset(view, 0, sizeof(*view));
    view->sid = sim->session;

    /* Copy transcript as adversary messages */
    for (uint32_t i = 0; i < sim->transcript_len && i < UC_MAX_ROUNDS; i++) {
        view->adv_messages[i] = sim->transcript[i];
    }
    view->num_adv_messages = sim->transcript_len;
}

void uc_simulator_corrupt(UC_Simulator *sim, UC_PartyID target,
                           uint32_t round) {
    assert(sim != NULL);
    if (sim->num_corruptions < UC_MAX_CORRUPTIONS) {
        sim->corruptions[sim->num_corruptions].is_corrupted = true;
        sim->corruptions[sim->num_corruptions].corruptor = target;
        sim->corruptions[sim->num_corruptions].corrupt_round = round;
        sim->num_corruptions++;
    }
}

bool uc_simulator_controls(const UC_Simulator *sim, UC_PartyID target) {
    assert(sim != NULL);
    for (uint32_t i = 0; i < sim->num_corruptions; i++) {
        if (uc_pid_equal(&sim->corruptions[i].corruptor, &target))
            return true;
    }
    return false;
}

double uc_simulator_quality(const UC_Simulator *sim) {
    assert(sim != NULL);
    return sim->simulation_quality;
}

/* ---- L4: Dummy adversary ---- */
void uc_dummy_init(UC_DummyAdversary *dummy, UC_SessionID sid) {
    assert(dummy != NULL);
    memset(dummy, 0, sizeof(*dummy));
    dummy->state = UC_DUMMY_IDLE;
    dummy->has_pending = false;
    dummy->num_corrupted = 0;
    dummy->sid = sid;
}

bool uc_dummy_process(UC_DummyAdversary *dummy, const UC_Message *cmd,
                      UC_Message *result) {
    assert(dummy != NULL);
    assert(cmd != NULL);
    assert(result != NULL);

    memset(result, 0, sizeof(*result));

    switch (cmd->type) {
    case UC_MSG_CORRUPT:
        /* Dummy adversary corrupts the target party */
        if (dummy->num_corrupted < UC_MAX_CORRUPTIONS) {
            dummy->corrupted[dummy->num_corrupted++] = cmd->receiver;
        }
        dummy->state = UC_DUMMY_CORRUPT;
        *result = *cmd;
        result->type = UC_MSG_CORRUPT_REPLY;
        return true;

    case UC_MSG_ADVERSARY:
        /* Forward message to target party */
        dummy->pending = *cmd;
        dummy->has_pending = true;
        dummy->state = UC_DUMMY_DELIVER;
        *result = *cmd;
        result->type = UC_MSG_PROTOCOL;
        return true;

    case UC_MSG_PROTOCOL:
        /* Report received protocol message to environment */
        dummy->state = UC_DUMMY_REPORT;
        *result = *cmd;
        result->type = UC_MSG_OUTPUT;
        return true;

    default:
        dummy->state = UC_DUMMY_IDLE;
        *result = *cmd;
        return true;
    }
}

void uc_dummy_report(UC_DummyAdversary *dummy, const UC_Message *msg,
                     UC_Message *report) {
    assert(dummy != NULL);
    assert(msg != NULL);
    assert(report != NULL);

    *report = *msg;
    report->type = UC_MSG_OUTPUT;
    report->sender = msg->receiver; /* From the party that received */
}

/* ---- L5: Extraction ---- */
void uc_extract_init(UC_Extraction *ext) {
    assert(ext != NULL);
    memset(ext, 0, sizeof(*ext));
    ext->result = UC_EXTRACT_NONE;
}

UC_ExtractionResult uc_extract_witness(UC_Extraction *ext,
                                        const UC_Message *transcript,
                                        uint32_t trans_len,
                                        bool is_rewindable) {
    assert(ext != NULL);
    assert(transcript != NULL || trans_len == 0);

    /* In UC, the simulator extracts a witness from the adversary's
     * messages. For commitment protocols, this means finding (v, r)
     * such that Com(v; r) matches the commitment.
     *
     * Pedagogical implementation: search transcript for witness data. */
    if (trans_len == 0) {
        ext->result = UC_EXTRACT_FAIL;
        return UC_EXTRACT_FAIL;
    }

    /* Search for protocol messages containing witness hints */
    for (uint32_t i = 0; i < trans_len; i++) {
        if (transcript[i].type == UC_MSG_PROTOCOL &&
            transcript[i].payload_len > 0) {
            /* Extract first 256 bytes as candidate witness */
            uint32_t wlen = transcript[i].payload_len;
            if (wlen > 256) wlen = 256;
            memcpy(ext->witness, transcript[i].payload, wlen);
            ext->witness_len = wlen;
            ext->rounds_needed = i + 1;
            ext->straight_line = !is_rewindable;
            ext->result = UC_EXTRACT_SUCCESS;
            return UC_EXTRACT_SUCCESS;
        }
    }

    ext->result = UC_EXTRACT_FAIL;
    return UC_EXTRACT_FAIL;
}

/* ---- L5: Equivocation ---- */
void uc_equivocate_init(UC_Equivocation *eq, const uint8_t *trapdoor,
                         uint32_t td_len) {
    assert(eq != NULL);
    assert(trapdoor != NULL);
    memset(eq, 0, sizeof(*eq));
    eq->is_equivocable = true;
    memcpy(eq->trapdoor, trapdoor, td_len < 128 ? td_len : 128);
    eq->trapdoor_len = td_len;
}

bool uc_equivocate_commit(UC_Equivocation *eq,
                           const uint8_t *original, uint32_t orig_len,
                           const uint8_t *target, uint32_t target_len,
                           uint8_t *opening, uint32_t *opening_len) {
    assert(eq != NULL);
    assert(original != NULL);
    assert(target != NULL);
    assert(opening != NULL);
    assert(opening_len != NULL);

    if (!eq->is_equivocable) return false;

    /* Store original and target values */
    memcpy(eq->original_value, original, orig_len < 256 ? orig_len : 256);
    eq->original_len = orig_len;
    memcpy(eq->target_value, target, target_len < 256 ? target_len : 256);
    eq->target_len = target_len;

    /* Compute fake opening using trapdoor.
     * For Pedersen: opening' = (v - v' + x*r) / x mod q
     * Simplified: opening = XOR(target, trapdoor) for pedagogy */
    uint32_t olen = target_len < eq->trapdoor_len ? target_len : eq->trapdoor_len;
    for (uint32_t i = 0; i < olen; i++) {
        opening[i] = target[i] ^ eq->trapdoor[i % eq->trapdoor_len];
    }
    *opening_len = olen;
    return true;
}

/* ---- L6: Complete simulation run ---- */
bool uc_simulator_run(UC_Simulator *sim,
                       const UC_Message *transcript, uint32_t trans_len,
                       UC_IdealFunctionality *ideal_func,
                       UC_View *view) {
    assert(sim != NULL);
    assert(transcript != NULL || trans_len == 0);
    assert(ideal_func != NULL);
    assert(view != NULL);

    memset(view, 0, sizeof(*view));
    view->sid = sim->session;

    /* Feed each transcript message through simulator */
    for (uint32_t i = 0; i < trans_len; i++) {
        UC_Message resp;
        if (uc_simulator_feed_message(sim, &transcript[i], &resp)) {
            /* Store response in view */
            if (view->num_adv_messages < UC_MAX_ROUNDS) {
                view->adv_messages[view->num_adv_messages++] = resp;
            }

            /* If response is for ideal functionality, activate F */
            if (resp.type == UC_MSG_IDEAL_SEND) {
                UC_Message fresp;
                if (uc_ideal_activate(ideal_func, &resp, &fresp)) {
                    if (view->num_outputs < UC_MAX_PARTIES) {
                        view->outputs[view->num_outputs++] = fresp;
                    }
                }
            }
        }
    }

    return true;
}

/* ---- L2: View comparison for indistinguishability ---- */
void uc_view_compare(const UC_View *real_view, const UC_View *ideal_view,
                     UC_StatisticalDistance *sd) {
    assert(real_view != NULL);
    assert(ideal_view != NULL);
    assert(sd != NULL);

    /* Compare view sizes as a simple metric */
    double size_diff = (double)(real_view->num_adv_messages -
                                ideal_view->num_adv_messages);
    if (size_diff < 0) size_diff = -size_diff;

    bool same = (size_diff == 0.0);
    uc_stat_dist_record(sd, same, true);
}

/* ---- Debug ---- */
void uc_simulator_print(const UC_Simulator *sim) {
    if (!sim) return;
    printf("[SIM] pid=%u target=%d mode=%d steps=%llu quality=%.4f\n",
           sim->identity.index, (int)sim->target_functionality,
           (int)sim->mode, (unsigned long long)sim->total_sim_steps,
           sim->simulation_quality);
    printf("  transcript=%u corruptions=%u msgs(to_F=%u from_F=%u)\n",
           sim->transcript_len, sim->num_corruptions,
           sim->msgs_to_ideal, sim->msgs_from_ideal);
}
