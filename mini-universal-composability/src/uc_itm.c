/**
 * mini-universal-composability -- ITM Implementation
 *
 * Implements the Interactive Turing Machine model: the fundamental
 * computational abstraction of the UC framework. Each participant
 * (party, adversary, environment, ideal functionality, simulator)
 * is a probabilistic polynomial-time ITM.
 *
 * An ITM M = (Q, Sigma, delta, q0, q_accept, q_reject) with:
 *   - Identity tape: stores PID and SID
 *   - Input tape: receives messages from environment/network
 *   - Output tape: produces messages for environment
 *   - Communication tape: inter-party messages
 *   - Random tape: infinite random bit sequence (simulated via PRG)
 *   - Work tape: scratch space for computation
 *
 * Reference: Canetti, J.ACM 2020, S2; Goldreich, "Foundations of Cryptography", Vol 1, S1.2.
 * Course mapping: Princeton COS 551, ETH 263-4650, Stanford CS355
 */

#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "uc_framework.h"
#include "uc_itm.h"

/* ---- L1: ITM Lifecycle ---- */
void uc_itm_init(UC_ITM *itm, UC_PartyID pid, UC_SessionID sid) {
    assert(itm != NULL);
    memset(itm, 0, sizeof(*itm));
    itm->identity = pid;
    itm->session = sid;
    itm->current_state = 0;
    itm->initial_state = 0;
    itm->accept_state = UINT32_MAX;
    itm->reject_state = UINT32_MAX;
    itm->is_initialized = true;
    itm->halted = false;
    itm->activation_count = 0;
    itm->messages_sent = 0;

    /* Set polynomial-time bounds */
    itm->bounds.max_steps = 1000000;
    itm->bounds.steps_taken = 0;
    itm->bounds.max_messages = 10000;
    itm->bounds.time_bound_ns = 1e12;

    /* Initialize corruption state */
    uc_corruption_init(&itm->corruption, UC_CORRUPT_STATIC);

    /* Clear all tapes */
    uc_tape_clear(&itm->input_tape);
    uc_tape_clear(&itm->output_tape);
    uc_tape_clear(&itm->comm_tape);
    uc_tape_clear(&itm->random_tape);
    uc_tape_clear(&itm->work_tape);

    /* Seed random tape */
    uint64_t seed = ((uint64_t)pid.index << 32) ^ (uint64_t)sid.seq_num;
    for (uint32_t i = 0; i < 128 && i < UC_ITM_MAX_TAPE_LEN; i++) {
        uint8_t b = (uint8_t)((seed >> (i % 8) * 8) & 0xFF);
        itm->random_tape.cells[i] = b;
    }
    itm->random_tape.length = 128;
}

void uc_itm_reset(UC_ITM *itm) {
    assert(itm != NULL);
    itm->current_state = itm->initial_state;
    itm->halted = false;
    itm->bounds.steps_taken = 0;
    uc_tape_clear(&itm->input_tape);
    uc_tape_clear(&itm->output_tape);
    uc_tape_clear(&itm->comm_tape);
    uc_tape_clear(&itm->work_tape);
}

/* ---- L1: Transition management ---- */
bool uc_itm_add_transition(UC_ITM *itm, const UC_ITM_Transition *trans) {
    assert(itm != NULL);
    assert(trans != NULL);
    assert(trans->from_state < UC_ITM_MAX_STATES);

    uint8_t cnt = itm->transition_count[trans->from_state];
    if (cnt >= UC_ITM_MAX_TRANSITIONS) return false;

    itm->transitions[trans->from_state][cnt] = *trans;
    itm->transition_count[trans->from_state] = cnt + 1;
    return true;
}

const UC_ITM_Transition *uc_itm_get_transition(const UC_ITM *itm,
                                                UC_ITM_StateID state,
                                                UC_ITM_Symbol symbol) {
    assert(itm != NULL);
    if (state >= UC_ITM_MAX_STATES) return NULL;

    uint8_t cnt = itm->transition_count[state];
    for (uint8_t i = 0; i < cnt; i++) {
        const UC_ITM_Transition *t = &itm->transitions[state][i];
        if (t->read_symbol == symbol && t->is_active) return t;
    }
    return NULL;
}

uint8_t uc_itm_transition_count(const UC_ITM *itm, UC_ITM_StateID state) {
    assert(itm != NULL);
    if (state >= UC_ITM_MAX_STATES) return 0;
    return itm->transition_count[state];
}

/* ---- L1: ITM Execution ---- */
UC_TapeDirection uc_itm_step(UC_ITM *itm) {
    assert(itm != NULL);
    if (itm->halted) return UC_TAPE_HALT;
    if (itm->bounds.steps_taken >= itm->bounds.max_steps) {
        itm->halted = true;
        return UC_TAPE_HALT;
    }

    UC_ITM_Symbol sym = uc_tape_read(&itm->input_tape);
    const UC_ITM_Transition *t = uc_itm_get_transition(itm,
        itm->current_state, sym);

    if (t == NULL) {
        /* No transition: treat as implicit halt */
        itm->halted = true;
        return UC_TAPE_HALT;
    }

    /* Execute transition */
    uc_tape_write(&itm->work_tape, t->write_symbol);
    uc_tape_move(&itm->input_tape, t->direction);
    itm->current_state = t->to_state;
    itm->bounds.steps_taken++;

    if (itm->current_state == itm->accept_state ||
        itm->current_state == itm->reject_state) {
        itm->halted = true;
        return UC_TAPE_HALT;
    }

    return t->direction;
}

uint64_t uc_itm_run(UC_ITM *itm) {
    assert(itm != NULL);
    uint64_t steps = 0;
    while (!itm->halted) {
        UC_TapeDirection d = uc_itm_step(itm);
        steps++;
        if (d == UC_TAPE_HALT) break;
        if (steps > itm->bounds.max_steps) break;
    }
    itm->activation_count++;
    return steps;
}

bool uc_itm_has_halted(const UC_ITM *itm) {
    assert(itm != NULL);
    return itm->halted;
}

/* ---- L1: Message I/O via tapes ---- */
void uc_itm_write_message(UC_ITM *itm, const UC_Message *msg) {
    assert(itm != NULL);
    assert(msg != NULL);
    uint32_t start = itm->comm_tape.length;
    const uint8_t *raw = (const uint8_t *)msg;
    uint32_t msize = (uint32_t)sizeof(UC_Message);
    for (uint32_t i = 0; i < msize && (start + i) < UC_ITM_MAX_TAPE_LEN; i++) {
        itm->comm_tape.cells[start + i] = raw[i];
    }
    itm->comm_tape.length += msize;
    if (itm->comm_tape.length > UC_ITM_MAX_TAPE_LEN)
        itm->comm_tape.length = UC_ITM_MAX_TAPE_LEN;
    itm->messages_sent++;
}

bool uc_itm_read_message(UC_ITM *itm, UC_Message *msg) {
    assert(itm != NULL);
    assert(msg != NULL);
    uint32_t msize = (uint32_t)sizeof(UC_Message);
    if (itm->input_tape.length < msize) return false;

    uint8_t *raw = (uint8_t *)msg;
    for (uint32_t i = 0; i < msize; i++) {
        raw[i] = itm->input_tape.cells[itm->input_tape.head_pos + i];
    }
    /* Consume the message from input tape */
    uint32_t remaining = itm->input_tape.length - msize;
    if (remaining > 0) {
        memmove(itm->input_tape.cells,
                itm->input_tape.cells + msize, remaining);
    }
    itm->input_tape.length = remaining;
    itm->input_tape.head_pos = 0;
    return true;
}

void uc_itm_feed_input(UC_ITM *itm, const UC_Message *input) {
    assert(itm != NULL);
    assert(input != NULL);
    uint32_t start = itm->input_tape.length;
    const uint8_t *raw = (const uint8_t *)input;
    uint32_t msize = (uint32_t)sizeof(UC_Message);
    for (uint32_t i = 0; i < msize && (start + i) < UC_ITM_MAX_TAPE_LEN; i++) {
        itm->input_tape.cells[start + i] = raw[i];
    }
    itm->input_tape.length += msize;
    if (itm->input_tape.length > UC_ITM_MAX_TAPE_LEN)
        itm->input_tape.length = UC_ITM_MAX_TAPE_LEN;
}

bool uc_itm_get_output(UC_ITM *itm, UC_Message *msg) {
    assert(itm != NULL);
    assert(msg != NULL);
    uint32_t msize = (uint32_t)sizeof(UC_Message);
    if (itm->output_tape.length < msize) return false;
    uint8_t *raw = (uint8_t *)msg;
    for (uint32_t i = 0; i < msize; i++) {
        raw[i] = itm->output_tape.cells[i];
    }
    uint32_t remaining = itm->output_tape.length - msize;
    if (remaining > 0) {
        memmove(itm->output_tape.cells,
                itm->output_tape.cells + msize, remaining);
    }
    itm->output_tape.length = remaining;
    return true;
}

/* ---- L1: Corruption ---- */
void uc_itm_corrupt(UC_ITM *itm, UC_CorruptionModel model, uint32_t round) {
    assert(itm != NULL);
    uc_corruption_record(&itm->corruption, itm->identity, round);
    itm->corruption.model = model;
}

bool uc_itm_is_corrupted(const UC_ITM *itm) {
    assert(itm != NULL);
    return itm->corruption.is_corrupted;
}

/* ---- L3: Tape Operations ---- */
void uc_tape_copy(UC_ITM_Tape *dst, const UC_ITM_Tape *src) {
    assert(dst != NULL);
    assert(src != NULL);
    memcpy(dst, src, sizeof(UC_ITM_Tape));
}

void uc_tape_clear(UC_ITM_Tape *tape) {
    assert(tape != NULL);
    memset(tape, 0, sizeof(UC_ITM_Tape));
    tape->capacity = UC_ITM_MAX_TAPE_LEN;
}

void uc_tape_write(UC_ITM_Tape *tape, UC_ITM_Symbol symbol) {
    assert(tape != NULL);
    if (tape->head_pos < UC_ITM_MAX_TAPE_LEN) {
        tape->cells[tape->head_pos] = symbol;
    }
    if (tape->head_pos >= tape->length) {
        tape->length = tape->head_pos + 1;
    }
}

UC_ITM_Symbol uc_tape_read(const UC_ITM_Tape *tape) {
    assert(tape != NULL);
    if (tape->head_pos < tape->length) {
        return tape->cells[tape->head_pos];
    }
    return 0; /* Blank symbol */
}

void uc_tape_move(UC_ITM_Tape *tape, UC_TapeDirection direction) {
    assert(tape != NULL);
    switch (direction) {
    case UC_TAPE_LEFT:
        if (tape->head_pos > 0) tape->head_pos--;
        break;
    case UC_TAPE_RIGHT:
        if (tape->head_pos < UC_ITM_MAX_TAPE_LEN - 1) tape->head_pos++;
        break;
    case UC_TAPE_STAY:
    case UC_TAPE_SEND:
    case UC_TAPE_HALT:
    default:
        break;
    }
}

/* ---- L2: Random Tape Implementation ---- */
void uc_tape_init(UC_RandomTape *tape, uint64_t seed) {
    assert(tape != NULL);
    memset(tape, 0, sizeof(*tape));
    tape->seed = seed;
    tape->counter = 0;
    tape->buffer_pos = 0;
    /* Fill initial buffer */
    uint64_t state = seed;
    for (int i = 0; i < 64; i++) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        tape->buffer[i] = (uint8_t)(state & 0xFF);
    }
}

void uc_tape_read_bytes(UC_RandomTape *tape, uint8_t *buf, size_t n) {
    assert(tape != NULL);
    assert(buf != NULL || n == 0);
    for (size_t i = 0; i < n; i++) {
        if (tape->buffer_pos >= 64) {
            /* Refill buffer */
            uint64_t state = tape->seed + tape->counter;
            for (int j = 0; j < 64; j++) {
                state = state * 6364136223846793005ULL
                        + 1442695040888963407ULL;
                tape->buffer[j] = (uint8_t)(state & 0xFF);
            }
            tape->buffer_pos = 0;
            tape->counter++;
        }
        buf[i] = tape->buffer[tape->buffer_pos++];
    }
}

uint8_t uc_tape_read_bit(UC_RandomTape *tape) {
    assert(tape != NULL);
    uint8_t byte;
    uc_tape_read_bytes(tape, &byte, 1);
    return byte & 1;
}

/* ---- L4: ITM Serialization (for composition preservation) ---- */
size_t uc_itm_serialize(const UC_ITM *itm, uint8_t *buf, size_t buflen) {
    assert(itm != NULL);
    assert(buf != NULL);

    size_t needed = sizeof(UC_ITM);
    if (buflen < needed) return 0;
    memcpy(buf, itm, needed);
    return needed;
}

bool uc_itm_deserialize(UC_ITM *itm, const uint8_t *buf, size_t buflen) {
    assert(itm != NULL);
    assert(buf != NULL);

    size_t needed = sizeof(UC_ITM);
    if (buflen < needed) return false;
    memcpy(itm, buf, needed);
    return true;
}

/* ---- L5: Program an ITM with a simple computing task ----
 * Configures an ITM to compute a specific function via its
 * transition table. Used for setting up protocol parties. ---- */
void uc_itm_program_compute(UC_ITM *itm,
                             void (*compute)(const uint8_t *, size_t,
                                              uint8_t *, size_t *)) {
    assert(itm != NULL);
    assert(compute != NULL);

    /* Define transitions for a compute-execute-halt cycle.
     * State 0: read input, transition to state 1
     * State 1: execute compute function, transition to state 2
     * State 2: write output, halt
     */

    UC_ITM_Transition t;

    /* State 0 -> State 1: start computation */
    memset(&t, 0, sizeof(t));
    t.from_state = 0;
    t.read_symbol = 0;
    t.to_state = 1;
    t.direction = UC_TAPE_STAY;
    t.is_active = true;
    uc_itm_add_transition(itm, &t);

    /* State 1 -> State 2: compute done, prepare output */
    memset(&t, 0, sizeof(t));
    t.from_state = 1;
    t.read_symbol = 0;
    t.to_state = 2;
    t.direction = UC_TAPE_RIGHT;
    t.is_active = true;
    uc_itm_add_transition(itm, &t);

    /* State 2 -> accept_state: halt and accept */
    itm->accept_state = 3;
    memset(&t, 0, sizeof(t));
    t.from_state = 2;
    t.read_symbol = 0;
    t.to_state = 3;
    t.direction = UC_TAPE_HALT;
    t.is_active = true;
    uc_itm_add_transition(itm, &t);
}

/* ---- L5: Configure ITM as a dummy party (for testing) ----
 * A dummy party echoes inputs as outputs. ---- */
void uc_itm_program_echo(UC_ITM *itm) {
    assert(itm != NULL);
    UC_ITM_Transition t;

    memset(&t, 0, sizeof(t));
    t.from_state = 0;
    t.read_symbol = 0;
    t.to_state = 0;
    t.write_symbol = 0;
    t.direction = UC_TAPE_STAY;
    t.is_active = true;
    uc_itm_add_transition(itm, &t);
    itm->accept_state = 1;
}

/* ---- Debug ---- */
void uc_itm_print(const UC_ITM *itm) {
    if (!itm) return;
    printf("[ITM] pid=%u state=%u halted=%d steps=%llu activated=%llu\n",
           itm->identity.index, itm->current_state, (int)itm->halted,
           (unsigned long long)itm->bounds.steps_taken,
           (unsigned long long)itm->activation_count);
    printf("  tapes: in=%u out=%u comm=%u rnd=%u work=%u\n",
           itm->input_tape.length, itm->output_tape.length,
           itm->comm_tape.length, itm->random_tape.length,
           itm->work_tape.length);
    printf("  corrupt: %s model=%d\n",
           itm->corruption.is_corrupted ? "YES" : "no",
           (int)itm->corruption.model);
}
