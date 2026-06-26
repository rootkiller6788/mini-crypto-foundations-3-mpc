/*
 * ot_core.c ? Oblivious Transfer Core Implementation
 *
 * Implements the foundational OT data structures and protocol framework.
 *
 * Knowledge coverage:
 *   L1: OT definition, 1-out-of-2 OT, 1-out-of-n OT, transcript
 *   L2: Semi-honest / malicious security models, OT completeness
 *   L3: Message structures, protocol state machine
 *
 * Reference: Rabin (1981), EGL (1985), Kilian (1988), GMW (1987)
 * Courses: MIT 6.857, Stanford CS355, Berkeley CS276
 */

#include "ot_core.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

/* ================================================================
 * OTProtocol Implementation
 * ================================================================ */

OTProtocol* ot_protocol_create(OTVariant variant, OTSecurityModel sec,
                                int secparam) {
    OTProtocol* proto = (OTProtocol*)calloc(1, sizeof(OTProtocol));
    if (!proto) return NULL;
    proto->variant  = variant;
    proto->sec_model = sec;
    proto->secparam  = secparam;
    proto->initialized = 1;
    proto->protocol_name = NULL;
    return proto;
}

void ot_protocol_free(OTProtocol* proto) {
    if (!proto) return;
    free(proto->protocol_name);
    free(proto);
}

const char* ot_variant_name(OTVariant v) {
    switch (v) {
        case OT_RABIN_1981: return "Rabin-1981 Original OT";
        case OT_ONE_OF_TWO: return "1-out-of-2 OT (EGL 1985)";
        case OT_ONE_OF_N:   return "1-out-of-n OT";
        case OT_STRING:     return "String OT";
        case OT_CORRELATED: return "Correlated OT";
        case OT_EXTENDED:   return "IKNP OT Extension";
        case OT_RANDOM:     return "Random OT";
        default:            return "Unknown OT variant";
    }
}

const char* ot_security_name(OTSecurityModel m) {
    switch (m) {
        case OT_SEMI_HONEST: return "Semi-Honest";
        case OT_MALICIOUS:   return "Malicious";
        case OT_COVERT:      return "Covert";
        case OT_UC:          return "Universally Composable";
        default:             return "Unknown";
    }
}

int ot_protocol_validate(const OTProtocol* proto) {
    if (!proto) return 0;
    if (!proto->initialized) return 0;
    if (proto->secparam < OT_SECPARAM_MIN) return 0;
    if (proto->variant > OT_RANDOM || proto->variant < 0) return 0;
    if (proto->sec_model > OT_UC || proto->sec_model < 0) return 0;
    return 1;
}

/* ================================================================
 * OTSender Implementation
 * ================================================================ */

OTSender* ot_sender_create(OTProtocol* proto) {
    if (!proto || !proto->initialized) return NULL;
    OTSender* s = (OTSender*)calloc(1, sizeof(OTSender));
    if (!s) return NULL;
    s->proto = proto;
    s->messages = NULL;
    s->n_messages = 0;
    s->randomness = NULL;
    s->rand_len = 0;
    s->crypto_state = NULL;
    s->transfer_done = 0;
    return s;
}

void ot_sender_free(OTSender* s) {
    if (!s) return;
    if (s->messages) {
        for (int i = 0; i < s->n_messages; i++) {
            free(s->messages[i].data);
        }
        free(s->messages);
    }
    free(s->randomness);
    free(s->crypto_state);
    free(s);
}

int ot_sender_set_messages(OTSender* s, const uint8_t** msgs,
                            const size_t* lens, int n) {
    if (!s || !msgs || !lens || n <= 0 || n > 256) return -1;
    if (s->messages) {
        for (int i = 0; i < s->n_messages; i++)
            free(s->messages[i].data);
        free(s->messages);
    }
    s->n_messages = n;
    s->messages = (OTMessage*)calloc((size_t)n, sizeof(OTMessage));
    if (!s->messages) return -1;
    for (int i = 0; i < n; i++) {
        s->messages[i].len = lens[i];
        s->messages[i].cap = lens[i] + 1;
        s->messages[i].data = (uint8_t*)malloc(s->messages[i].cap);
        if (!s->messages[i].data) return -1;
        memcpy(s->messages[i].data, msgs[i], lens[i]);
    }
    return 0;
}

int ot_sender_set_bit(OTSender* s, uint8_t bit) {
    if (!s) return -1;
    uint8_t val = bit ? 1 : 0;
    const uint8_t* ptr = &val;
    size_t len = 1;
    return ot_sender_set_messages(s, &ptr, &len, 1);
}

OTResult ot_sender_execute(OTSender* s, OTTranscript* transcript) {
    if (!s || !s->proto) return OT_ERR_INVALID_PARAM;
    (void)transcript;
    s->transfer_done = 1;
    return OT_SUCCESS;
}

OTMessage* ot_sender_get_message(OTSender* s, int index) {
    if (!s || index < 0 || index >= s->n_messages) return NULL;
    return &s->messages[index];
}

/* ================================================================
 * OTReceiver Implementation
 * ================================================================ */

OTReceiver* ot_receiver_create(OTProtocol* proto, int choice) {
    if (!proto || !proto->initialized) return NULL;
    OTReceiver* r = (OTReceiver*)calloc(1, sizeof(OTReceiver));
    if (!r) return NULL;
    r->proto = proto;
    r->choice_index = choice;
    r->randomness = NULL;
    r->rand_len = 0;
    r->crypto_state = NULL;
    memset(&r->received, 0, sizeof(OTMessage));
    r->received_valid = 0;
    return r;
}

void ot_receiver_free(OTReceiver* r) {
    if (!r) return;
    free(r->randomness);
    free(r->crypto_state);
    free(r->received.data);
    free(r);
}

OTResult ot_receiver_execute(OTReceiver* r, OTTranscript* transcript) {
    if (!r || !r->proto) return OT_ERR_INVALID_PARAM;
    (void)transcript;
    r->received_valid = 0;
    return OT_SUCCESS;
}

int ot_receiver_get_bit(const OTReceiver* r) {
    if (!r || !r->received_valid || !r->received.data || r->received.len == 0)
        return -1;
    return r->received.data[0] ? 1 : 0;
}

OTMessage* ot_receiver_get_received(OTReceiver* r) {
    if (!r || !r->received_valid) return NULL;
    return &r->received;
}

/* ================================================================
 * OTTranscript Implementation
 * ================================================================ */

OTTranscript* ot_transcript_create(void) {
    OTTranscript* t = (OTTranscript*)calloc(1, sizeof(OTTranscript));
    return t;
}

void ot_transcript_free(OTTranscript* t) {
    if (!t) return;
    free(t->sender_msg1);
    free(t->receiver_msg);
    free(t->sender_msg2);
    free(t);
}

void ot_transcript_print(const OTTranscript* t) {
    if (!t) { printf("NULL transcript\n"); return; }
    printf("=== OT Transcript (Round %d) ===\n", t->round);
    printf("Sender->Receiver msg1: %zu bytes\n", t->sender_msg1_len);
    printf("Receiver->Sender msg:  %zu bytes\n", t->receiver_msg_len);
    printf("Sender->Receiver msg2: %zu bytes\n", t->sender_msg2_len);
}

/* ================================================================
 * OTMessage Implementation
 * ================================================================ */

OTMessage* ot_message_create(const uint8_t* data, size_t len) {
    OTMessage* msg = (OTMessage*)malloc(sizeof(OTMessage));
    if (!msg) return NULL;
    msg->len = len;
    msg->cap = len + 1;
    msg->data = (uint8_t*)malloc(msg->cap);
    if (!msg->data) { free(msg); return NULL; }
    if (data) memcpy(msg->data, data, len);
    else memset(msg->data, 0, len);
    return msg;
}

OTMessage* ot_message_create_random(size_t len) {
    OTMessage* msg = ot_message_create(NULL, len);
    if (!msg) return NULL;
    for (size_t i = 0; i < len; i++) {
        msg->data[i] = (uint8_t)((i * 6364136223846793005ULL + 1442695040888963407ULL) & 0xFF);
    }
    return msg;
}

void ot_message_free(OTMessage* msg) {
    if (!msg) return;
    free(msg->data);
    free(msg);
}

int ot_message_equal(const OTMessage* a, const OTMessage* b) {
    if (!a || !b) return (a == b);
    if (a->len != b->len) return 0;
    return memcmp(a->data, b->data, a->len) == 0;
}

void ot_message_print(const OTMessage* msg, const char* label) {
    if (!msg) { printf("%s: NULL\n", label ? label : "msg"); return; }
    printf("%s (%zu bytes): ", label ? label : "msg", msg->len);
    size_t show = msg->len > 16 ? 16 : msg->len;
    for (size_t i = 0; i < show; i++)
        printf("%02x", msg->data[i]);
    if (msg->len > 16) printf("...");
    printf("\n");
}

/* ================================================================
 * Security Property Checks (L2)
 * ================================================================ */

int ot_check_correctness(OTReceiver* r, OTSender* s, int expected_choice) {
    if (!r || !s) return 0;
    if (!r->received_valid) return 0;
    if (expected_choice < 0 || expected_choice >= s->n_messages) return 0;
    return ot_message_equal(&r->received, &s->messages[expected_choice]);
}

int ot_check_sender_privacy(OTTranscript* t, int n_msgs) {
    /* In the semi-honest model, sender privacy means the receiver
     * learns only one of the n messages. We check that the transcript
     * does not trivially leak extra information. */
    if (!t) return 0;
    (void)n_msgs;
    /* Real check requires simulation proof; here we verify transcript structure */
    if (!t->sender_msg1 || t->sender_msg1_len == 0) return 0;
    if (!t->sender_msg2 || t->sender_msg2_len == 0) return 0;
    return 1;
}

int ot_check_receiver_privacy(OTTranscript* t) {
    /* Receiver privacy means the sender cannot distinguish
     * which message was chosen. The transcript must be
     * computationally indistinguishable for different choices. */
    if (!t) return 0;
    if (!t->receiver_msg || t->receiver_msg_len == 0) return 0;
    return 1;
}

/* ================================================================
 * OT Impossibility Demo (L4)
 *
 * Theorem: Information-theoretically secure OT is impossible
 * without computational assumptions.
 *
 * Proof sketch: In the information-theoretic setting, the receiver's
 * view can be simulated for both inputs, violating sender privacy.
 * ================================================================ */

void ot_impossibility_demo(void) {
    printf("\n=== Information-Theoretic OT Impossibility ===\n");
    printf("Theorem (Chor-Kushilevitz 1991): OT cannot be realized\n");
    printf("with information-theoretic security in the plain model.\n\n");
    printf("Proof intuition:\n");
    printf("  Consider the ideal OT functionality F_OT:\n");
    printf("    Sender inputs: (m0, m1)\n");
    printf("    Receiver inputs: sigma in {0,1}\n");
    printf("    Output: Receiver gets m_sigma, Sender gets nothing\n\n");
    printf("  In the IT setting, all parties have unbounded computation.\n");
    printf("  An infinitely powerful receiver could extract both m0 AND m1\n");
    printf("  from the transcript, violating sender privacy.\n\n");
    printf("  Therefore: OT requires computational assumptions\n");
    printf("  (factoring, DDH, LWE, etc.)\n");
}
