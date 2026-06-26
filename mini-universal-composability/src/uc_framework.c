/**
 * mini-universal-composability -- UC Framework Core Implementation
 *
 * Implements foundational types and operations of the UC framework.
 * Every UC execution involves an environment Z, a protocol pi (set of
 * ITMs), an adversary A, and a session identifier SID.
 *
 * Execution model (activation-driven):
 *   1. Z is activated first, produces inputs for parties
 *   2. When a party sends a message, the recipient is activated
 *   3. Adversary A controls message delivery (network model)
 *   4. Honest parties follow pi; corrupted parties follow A
 *   5. Outputs return to Z
 *
 * Reference: Canetti, "Universally Composable Security", J.ACM 2020, S2-3.
 * Course mapping: Princeton COS 551, ETH 263-4650, Stanford CS355
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <time.h>
#include "uc_framework.h"

/* ---- Internal framework state (global) ---- */
static uint32_t g_lambda = UC_SECURITY_PARAM;
static uint32_t g_stat_param = UC_STAT_SECURITY_PARAM;
static bool g_initialized = false;
static uint64_t g_init_time = 0;

/* ---- L1: Framework lifecycle ---- */
void uc_framework_init(uint32_t lambda, uint32_t stat_param) {
    assert(lambda >= 64);
    assert(lambda <= 512);
    assert(stat_param >= 20);
    g_lambda = lambda;
    g_stat_param = stat_param;
    g_initialized = true;
    g_init_time = (uint64_t)time(NULL);
}

void uc_framework_cleanup(void) {
    g_lambda = UC_SECURITY_PARAM;
    g_stat_param = UC_STAT_SECURITY_PARAM;
    g_initialized = false;
    g_init_time = 0;
}

uint32_t uc_framework_get_lambda(void) { return g_lambda; }
uint32_t uc_framework_get_stat_param(void) { return g_stat_param; }
bool uc_framework_is_initialized(void) { return g_initialized; }

double uc_negl_value(void) {
    double v = 1.0;
    for (uint32_t i = 0; i < g_lambda / 2; i++) v *= 0.5;
    return v;
}

/* ---- L1: Session Identifier (SID) operations ----
 * In UC, SIDs are public. They enable concurrent composition. ---- */
void uc_sid_create(UC_SessionID *sid, const uint8_t *data, size_t len,
                    uint32_t seq) {
    assert(sid != NULL);
    assert(data != NULL || len == 0);
    assert(len <= UC_SESSION_ID_LEN);
    memset(sid->data, 0, UC_SESSION_ID_LEN);
    if (data != NULL && len > 0) {
        memcpy(sid->data, data,
               len < UC_SESSION_ID_LEN ? len : UC_SESSION_ID_LEN);
    }
    sid->seq_num = seq;
}

bool uc_sid_equal(const UC_SessionID *a, const UC_SessionID *b) {
    assert(a != NULL); assert(b != NULL);
    if (a->seq_num != b->seq_num) return false;
    return memcmp(a->data, b->data, UC_SESSION_ID_LEN) == 0;
}

int uc_sid_compare(const UC_SessionID *a, const UC_SessionID *b) {
    assert(a != NULL); assert(b != NULL);
    int c = memcmp(a->data, b->data, UC_SESSION_ID_LEN);
    if (c != 0) return c;
    if (a->seq_num < b->seq_num) return -1;
    if (a->seq_num > b->seq_num) return 1;
    return 0;
}

void uc_sid_random(UC_SessionID *sid) {
    assert(sid != NULL);
    uint64_t t = (uint64_t)time(NULL);
    uint8_t data[UC_SESSION_ID_LEN];
    uc_prg_simple(t ^ 0xDEADBEEFCAFE1234ULL, data, UC_SESSION_ID_LEN);
    uc_sid_create(sid, data, UC_SESSION_ID_LEN, 0);
}

/* ---- L1: Party Identifier (PID) operations ----
 * Each ITM has a unique PID. PIDs assigned by environment. ---- */
void uc_pid_create(UC_PartyID *pid, uint32_t index, const char *label) {
    assert(pid != NULL);
    assert(index < UC_MAX_PARTIES);
    memset(pid->id, 0, sizeof(pid->id));
    pid->index = index;
    if (label != NULL) {
        uint32_t hash = uc_hash_fnv1a(label, strlen(label));
        pid->id[0] = (uint8_t)(hash & 0xFF);
        pid->id[1] = (uint8_t)((hash >> 8) & 0xFF);
        pid->id[2] = (uint8_t)((hash >> 16) & 0xFF);
        pid->id[3] = (uint8_t)((hash >> 24) & 0xFF);
    }
    pid->id[28] = (uint8_t)((index >> 24) & 0xFF);
    pid->id[29] = (uint8_t)((index >> 16) & 0xFF);
    pid->id[30] = (uint8_t)((index >> 8) & 0xFF);
    pid->id[31] = (uint8_t)(index & 0xFF);
}

bool uc_pid_equal(const UC_PartyID *a, const UC_PartyID *b) {
    assert(a != NULL); assert(b != NULL);
    if (a->index != b->index) return false;
    return memcmp(a->id, b->id, sizeof(a->id)) == 0;
}

void uc_pid_random(UC_PartyID *pid, uint32_t index) {
    assert(pid != NULL);
    char label[32];
    uint64_t s = ((uint64_t)time(NULL) << 16) ^
                 ((uint64_t)index * 0x9E3779B97F4A7C15ULL);
    snprintf(label, sizeof(label), "party-%u-%llu", index,
             (unsigned long long)(s & 0xFFFF));
    uc_pid_create(pid, index, label);
    uint8_t rnd[24];
    uc_prg_simple(s ^ 0xABCDEF0123456789ULL, rnd, 24);
    memcpy(pid->id + 4, rnd, 24);
}

/* ---- L1: Message construction ---- */
void uc_msg_create(UC_Message *msg, UC_MessageType type,
                    UC_PartyID sender, UC_PartyID receiver,
                    UC_SessionID sid, uint32_t round,
                    const uint8_t *payload, size_t len) {
    assert(msg != NULL);
    assert(payload != NULL || len == 0);
    assert(len <= UC_MAX_MESSAGE_SIZE);
    memset(msg, 0, sizeof(*msg));
    msg->type = type;
    msg->sender = sender;
    msg->receiver = receiver;
    msg->sid = sid;
    msg->round = round;
    msg->payload_len = (uint32_t)len;
    if (payload != NULL && len > 0)
        memcpy(msg->payload, payload, len);
}

bool uc_msg_is_for(const UC_Message *msg, const UC_PartyID *pid) {
    assert(msg != NULL); assert(pid != NULL);
    return uc_pid_equal(&msg->receiver, pid);
}

bool uc_msg_in_session(const UC_Message *msg, const UC_SessionID *sid) {
    assert(msg != NULL); assert(sid != NULL);
    return uc_sid_equal(&msg->sid, sid);
}

/* ---- L1: Environment Z ----
 * Z is the distinguishing entity. Security definition:
 * pi UC-emulates phi iff forall PPT A exists PPT S forall PPT Z:
 *   |Pr[Z(EXEC[pi,A,Z])=1] - Pr[Z(EXEC[phi,S,Z])=1]| <= negl(lambda)
 * ---- */
void uc_env_init(UC_Environment *env, UC_PartyID pid, UC_SessionID sid) {
    assert(env != NULL);
    memset(env, 0, sizeof(*env));
    env->pid = pid;
    env->sid = sid;
    env->input_head = 0;
    env->input_count = 0;
    env->outputs_seen = 0;
    env->output_bit = false;
    env->random_index = 0;
    uint64_t t = (uint64_t)time(NULL);
    env->random_tape[0] = t ^ 0x9E3779B97F4A7C15ULL;
    env->random_tape[1] = env->random_tape[0] * 6364136223846793005ULL
                           + 1442695040888963407ULL;
    env->random_tape[2] = env->random_tape[1] * 6364136223846793005ULL
                           + 1442695040888963407ULL;
    env->random_tape[3] = env->random_tape[2] * 6364136223846793005ULL
                           + 1442695040888963407ULL;
}

bool uc_env_next_input(UC_Environment *env, UC_PartyID *target,
                       UC_Message *msg) {
    assert(env != NULL); assert(target != NULL); assert(msg != NULL);
    if (env->input_head < env->input_count) {
        *msg = env->input_queue[env->input_head];
        *target = msg->receiver;
        env->input_head++;
        return true;
    }
    if (env->outputs_seen >= 20) return false;
    uint64_t rnd = env->random_tape[env->random_index % 4];
    env->random_index++;
    env->random_tape[env->random_index % 4] =
        rnd * 6364136223846793005ULL + 1442695040888963407ULL;
    uint32_t party_idx = (uint32_t)(rnd % 8);
    UC_PartyID receiver;
    uc_pid_create(&receiver, party_idx, "party");
    uint8_t payload[32];
    for (int i = 0; i < 8; i++) {
        uint64_t w = env->random_tape[i % 4];
        payload[i*4]   = (uint8_t)(w & 0xFF);
        payload[i*4+1] = (uint8_t)((w >> 8) & 0xFF);
        payload[i*4+2] = (uint8_t)((w >> 16) & 0xFF);
        payload[i*4+3] = (uint8_t)((w >> 24) & 0xFF);
    }
    UC_Message input;
    uc_msg_create(&input, UC_MSG_INPUT, env->pid, receiver,
                  env->sid, env->outputs_seen, payload, 32);
    env->input_queue[env->input_count++] = input;
    *msg = env->input_queue[env->input_head];
    *target = msg->receiver;
    env->input_head++;
    return true;
}

void uc_env_receive_output(UC_Environment *env, const UC_Message *msg) {
    assert(env != NULL); assert(msg != NULL);
    env->outputs_seen++;
    uint8_t parity = 0;
    for (uint32_t i = 0; i < msg->payload_len && i < 64; i++)
        parity ^= msg->payload[i];
    env->random_tape[0] ^= ((uint64_t)parity
                             << ((env->outputs_seen % 8) * 8));
}

bool uc_env_final_output(UC_Environment *env) {
    assert(env != NULL);
    bool guess = false;
    for (int i = 0; i < 4; i++)
        guess ^= ((env->random_tape[i] >> (env->outputs_seen % 64)) & 1ULL);
    env->output_bit = guess;
    return guess;
}

void uc_env_inject_input(UC_Environment *env, const UC_Message *msg,
                          UC_PartyID target) {
    assert(env != NULL); assert(msg != NULL);
    if (env->input_count < UC_MAX_ROUNDS) {
        env->input_queue[env->input_count] = *msg;
        env->input_queue[env->input_count].receiver = target;
        env->input_count++;
    }
}

/* ---- L1: Corruption state management ---- */
void uc_corruption_init(UC_CorruptionState *cs, UC_CorruptionModel model) {
    assert(cs != NULL);
    memset(cs, 0, sizeof(*cs));
    cs->is_corrupted = false;
    cs->model = model;
    cs->corrupt_round = 0;
    memset(&cs->corruptor, 0, sizeof(cs->corruptor));
}

void uc_corruption_record(UC_CorruptionState *cs, UC_PartyID target,
                           uint32_t round) {
    assert(cs != NULL);
    cs->is_corrupted = true;
    cs->corruptor = target;
    cs->corrupt_round = round;
}

bool uc_corruption_reveals_state(const UC_CorruptionState *cs) {
    assert(cs != NULL);
    if (!cs->is_corrupted) return false;
    return (cs->model == UC_CORRUPT_MALICIOUS ||
            cs->model == UC_CORRUPT_ADAPTIVE);
}

/* ---- L2: Execution statistics ---- */
void uc_stats_init(UC_ExecutionStats *stats) {
    assert(stats != NULL);
    memset(stats, 0, sizeof(*stats));
}

void uc_stats_update(UC_ExecutionStats *stats, const UC_Message *msg,
                     uint64_t compute_ns) {
    assert(stats != NULL); assert(msg != NULL);
    stats->total_messages++;
    stats->total_compute_ns += compute_ns;
    if (msg->round > stats->total_rounds) stats->total_rounds = msg->round;
    uint32_t rcvr = msg->receiver.index + 1;
    if (rcvr > stats->parties_activated) stats->parties_activated = rcvr;
    if (stats->parties_activated > UC_MAX_PARTIES)
        stats->parties_activated = UC_MAX_PARTIES;
    switch (msg->type) {
    case UC_MSG_ADVERSARY:
    case UC_MSG_CORRUPT:
    case UC_MSG_CORRUPT_REPLY:
        stats->adv_messages++;
        break;
    default: break;
    }
    if (msg->type == UC_MSG_CORRUPT) stats->corruptions_done++;
}

/* ---- L2: Statistical distance & indistinguishability ---- */
void uc_stat_dist_init(UC_StatisticalDistance *sd) {
    assert(sd != NULL);
    memset(sd, 0, sizeof(*sd));
}

void uc_stat_dist_record(UC_StatisticalDistance *sd,
                          bool real_output, bool ideal_output) {
    assert(sd != NULL);
    double diff = (real_output == ideal_output) ? 0.0 : 1.0;
    sd->sum_abs_diff += diff;
    sd->samples++;
    if (diff > sd->max_diff) sd->max_diff = diff;
    sd->running_avg = 0.9 * sd->running_avg + 0.1 * diff;
}

UC_DistinguishResult uc_stat_dist_conclude(const UC_StatisticalDistance *sd,
                                            uint32_t lambda) {
    assert(sd != NULL);
    if (sd->samples < 10) return UC_INDETERMINATE;
    double threshold = 1.0;
    for (uint32_t i = 0; i < lambda / 2 && threshold > 1e-300; i++)
        threshold *= 0.5;
    if (sd->running_avg <= threshold) return UC_INDISTINGUISHABLE;
    return UC_DISTINGUISHABLE;
}

/* ---- L2: Negligible function test & polynomial bound check ---- */
bool uc_is_negligible(double value, uint32_t lambda) {
    assert(lambda > 0);
    double threshold = 1.0;
    for (uint32_t i = 0; i < lambda / 2 && threshold > 1e-300; i++)
        threshold *= 0.5;
    return value <= threshold;
}

bool uc_complexity_is_polynomial(const UC_ComplexityBound *bounds,
                                  uint32_t lambda) {
    assert(bounds != NULL);
    uint64_t poly_bound = (uint64_t)lambda;
    for (int i = 1; i < 5; i++) {
        if (poly_bound > UINT64_MAX / lambda) {
            poly_bound = UINT64_MAX; break;
        }
        poly_bound *= lambda;
    }
    if (poly_bound <= UINT64_MAX / 10) poly_bound *= 10;
    else poly_bound = UINT64_MAX;
    return bounds->max_steps <= poly_bound;
}

/* ---- L3: FNV-1a hash ---- */
uint32_t uc_hash_fnv1a(const void *data, size_t len) {
    assert(data != NULL || len == 0);
    const uint8_t *bytes = (const uint8_t *)data;
    uint32_t hash = 2166136261u;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint32_t)bytes[i];
        hash *= 16777619u;
    }
    return hash;
}

/* ---- L3: Simple PRG (PCG variant, pedagogical) ---- */
void uc_prg_simple(uint64_t seed, uint8_t *output, size_t len) {
    assert(output != NULL || len == 0);
    uint64_t state = seed;
    const uint64_t MULT = 6364136223846793005ULL;
    const uint64_t INC  = 1442695040888963407ULL;
    for (size_t i = 0; i < len; i++) {
        state = state * MULT + INC;
        uint64_t x = state;
        x ^= (x >> 18);
        x *= 0x2545F4914F6CDD1DULL;
        x ^= (x >> 27);
        output[i] = (uint8_t)(x & 0xFF);
    }
}

/* ---- Utility: timing ---- */
uint64_t uc_time_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---- Debug printing ---- */
void uc_msg_print(const UC_Message *msg) {
    if (!msg) return;
    printf("[UC_MSG] type=%d s=%u r=%u round=%u len=%u\n",
           (int)msg->type, msg->sender.index, msg->receiver.index,
           msg->round, msg->payload_len);
}

void uc_sid_print(const UC_SessionID *sid) {
    if (!sid) return;
    printf("[SID] seq=%u ", sid->seq_num);
    for (int i = 0; i < 8; i++) printf("%02x", sid->data[i]);
    printf("\n");
}

void uc_env_print(const UC_Environment *env) {
    if (!env) return;
    printf("[ENV] pid=%u outs=%u guess=%d q=%u/%u\n",
           env->pid.index, env->outputs_seen, (int)env->output_bit,
           env->input_head, env->input_count);
}
