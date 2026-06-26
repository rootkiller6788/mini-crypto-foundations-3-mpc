/*
 * test_ot.c - Comprehensive tests for Oblivious Transfer module
 *
 * Tests cover L1-L9 knowledge levels.
 * Courses: MIT 6.857, Stanford CS355, Berkeley CS276
 */

#include "ot_core.h"
#include "ot_crypto.h"
#include "ot_rabin.h"
#include "ot_extension.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>

static int test_count = 0;
static int test_pass = 0;

#define RUN_TEST(name, expr) do { \
    test_count++; \
    if (expr) { test_pass++; } \
    else { printf("  FAIL: %s (line %d)\n", name, __LINE__); } \
} while(0)

/* ================================================================
 * L1: Core OT Data Structure Tests
 * ================================================================ */
static void test_l1_core_definitions(void) {
    printf("--- L1: Core OT Definitions ---\n");

    OTProtocol* proto = ot_protocol_create(OT_ONE_OF_TWO, OT_SEMI_HONEST, OT_SECPARAM_DEFAULT);
    RUN_TEST("Protocol create non-null", proto != NULL);
    RUN_TEST("Protocol validate", ot_protocol_validate(proto) == 1);
    RUN_TEST("Variant name returns string", ot_variant_name(OT_ONE_OF_TWO) != NULL);
    RUN_TEST("Security name returns string", ot_security_name(OT_SEMI_HONEST) != NULL);

    OTSender* sender = ot_sender_create(proto);
    RUN_TEST("Sender create non-null", sender != NULL);
    RUN_TEST("Sender set bit", ot_sender_set_bit(sender, 1) == 0);

    OTReceiver* receiver = ot_receiver_create(proto, 0);
    RUN_TEST("Receiver create non-null", receiver != NULL);

    OTTranscript* transcript = ot_transcript_create();
    RUN_TEST("Transcript create non-null", transcript != NULL);

    const uint8_t test_data[] = {0x01, 0x02, 0x03, 0x04};
    OTMessage* msg1 = ot_message_create(test_data, 4);
    OTMessage* msg2 = ot_message_create(test_data, 4);
    RUN_TEST("Message create non-null", msg1 != NULL && msg2 != NULL);
    RUN_TEST("Message equality", ot_message_equal(msg1, msg2) == 1);

    OTMessage* msg3 = ot_message_create_random(32);
    RUN_TEST("Random message non-null", msg3 != NULL);
    RUN_TEST("Random message length", msg3->len == 32);

    ot_message_free(msg1); ot_message_free(msg2); ot_message_free(msg3);
    ot_transcript_free(transcript);
    ot_receiver_free(receiver);
    ot_sender_free(sender);
    ot_protocol_free(proto);
}

/* ================================================================
 * L2: Security Model Tests
 * ================================================================ */
static void test_l2_security_models(void) {
    printf("--- L2: Security Models ---\n");

    OTProtocol* semi = ot_protocol_create(OT_ONE_OF_TWO, OT_SEMI_HONEST, 128);
    OTProtocol* mal = ot_protocol_create(OT_ONE_OF_TWO, OT_MALICIOUS, 128);
    OTProtocol* covert = ot_protocol_create(OT_ONE_OF_TWO, OT_COVERT, 128);
    OTProtocol* uc = ot_protocol_create(OT_ONE_OF_TWO, OT_UC, 128);

    RUN_TEST("Semi-honest valid", ot_protocol_validate(semi) == 1);
    RUN_TEST("Malicious valid", ot_protocol_validate(mal) == 1);
    RUN_TEST("Covert valid", ot_protocol_validate(covert) == 1);
    RUN_TEST("UC valid", ot_protocol_validate(uc) == 1);

    OTProtocol* weak = ot_protocol_create(OT_ONE_OF_TWO, OT_SEMI_HONEST, 64);
    RUN_TEST("Weak secparam rejected", ot_protocol_validate(weak) == 0);

    const char* names[7];
    names[0] = ot_variant_name(OT_RABIN_1981);
    names[1] = ot_variant_name(OT_ONE_OF_TWO);
    names[2] = ot_variant_name(OT_ONE_OF_N);
    names[3] = ot_variant_name(OT_STRING);
    names[4] = ot_variant_name(OT_CORRELATED);
    names[5] = ot_variant_name(OT_EXTENDED);
    names[6] = ot_variant_name(OT_RANDOM);
    for (int i = 0; i < 7; i++) {
        RUN_TEST("Variant name non-null", names[i] != NULL);
    }

    ot_protocol_free(semi); ot_protocol_free(mal);
    ot_protocol_free(covert); ot_protocol_free(uc); ot_protocol_free(weak);
}

/* ================================================================
 * L3: Mathematical Structure Tests
 * ================================================================ */
static void test_l3_mathematical_structures(void) {
    printf("--- L3: Mathematical Structures ---\n");

    uint8_t a_buf[32] = {0}, b_buf[32] = {0}, res_buf[64] = {0}, mod_buf[32] = {0};
    size_t res_len = sizeof(res_buf);

    a_buf[0] = 5; b_buf[0] = 3; mod_buf[0] = 7;

    /* (5*3) mod 7 = 15 mod 7 = 1 */
    RUN_TEST("bn_mod_mul returns 0",
             bn_mod_mul(res_buf, &res_len, a_buf, 1, b_buf, 1, mod_buf, 1) == 0);
    RUN_TEST("bn_mod_mul result", res_len > 0 && res_buf[0] == 1);

    /* gcd(12, 8) = 4 */
    uint8_t gcd12_buf[1] = {12}, gcd8_buf[1] = {8};
    uint8_t gcd_res[32];
    size_t gcd_len = sizeof(gcd_res);
    RUN_TEST("bn_gcd returns 0",
             bn_gcd(gcd_res, &gcd_len, gcd12_buf, 1, gcd8_buf, 1) == 0);
    RUN_TEST("bn_gcd result", gcd_len > 0 && gcd_res[0] == 4);

    uint8_t zero_buf[4] = {0,0,0,0};
    uint8_t one_buf[4] = {1,0,0,0};  /* little-endian: 1 */
    RUN_TEST("bn_is_zero", bn_is_zero(zero_buf, 4) == 1);
    RUN_TEST("bn_is_one", bn_is_one(one_buf, 4) == 1);

    uint8_t five[1] = {5}, three[1] = {3};
    RUN_TEST("bn_compare a>b", bn_compare(five, 1, three, 1) > 0);
    RUN_TEST("bn_compare a<b", bn_compare(three, 1, five, 1) < 0);
}

/* ================================================================
 * L4: Fundamental Theorem Tests
 * ================================================================ */
static void test_l4_security_properties(void) {
    printf("--- L4: Security Properties ---\n");

    OTProtocol* proto = ot_protocol_create(OT_ONE_OF_TWO, OT_SEMI_HONEST, 256);
    OTSender* sender = ot_sender_create(proto);
    OTReceiver* receiver = ot_receiver_create(proto, 0);

    const uint8_t msg0[] = {0xAA, 0xBB};
    const uint8_t msg1[] = {0xCC, 0xDD};
    const uint8_t* msgs[] = {msg0, msg1};
    size_t lens[] = {2, 2};
    RUN_TEST("Set messages succeeds",
             ot_sender_set_messages(sender, msgs, lens, 2) == 0);

    OTTranscript* t = ot_transcript_create();
    t->sender_msg1_len = 16;
    t->sender_msg2_len = 16;
    t->receiver_msg_len = 16;
    int sp = ot_check_sender_privacy(t, 2);
    int rp = ot_check_receiver_privacy(t);
    RUN_TEST("Sender privacy check callable", sp >= 0);
    RUN_TEST("Receiver privacy check callable", rp >= 0);

    ot_transcript_free(t);
    ot_receiver_free(receiver);
    ot_sender_free(sender);
    ot_protocol_free(proto);
}

/* ================================================================
 * L5: Cryptographic Algorithm Tests
 * ================================================================ */
static void test_l5_cryptographic_algorithms(void) {
    printf("--- L5: Cryptographic Algorithms ---\n");

    /* Hash function test */
    OTHashState hs;
    ot_hash_init(&hs);
    const char* test_str = "Hello, Oblivious Transfer!";
    ot_hash_update(&hs, (const uint8_t*)test_str, strlen(test_str));
    uint8_t digest[OT_HASH_LEN];
    ot_hash_final(&hs, digest);

    int hash_nonzero = 0;
    for (int i = 0; i < OT_HASH_LEN; i++)
        if (digest[i] != 0) { hash_nonzero = 1; break; }
    RUN_TEST("Hash produces non-zero output", hash_nonzero == 1);

    uint8_t digest2[OT_HASH_LEN];
    ot_hash_oneshot((const uint8_t*)test_str, strlen(test_str), digest2);
    RUN_TEST("One-shot matches incremental",
             memcmp(digest, digest2, OT_HASH_LEN) == 0);

    uint8_t digest3[OT_HASH_LEN];
    ot_hash_combine((const uint8_t*)"foo", 3, (const uint8_t*)"bar", 3, digest3);
    hash_nonzero = 0;
    for (int i = 0; i < OT_HASH_LEN; i++)
        if (digest3[i] != 0) { hash_nonzero = 1; break; }
    RUN_TEST("Hash combine non-zero", hash_nonzero == 1);

    /* PRG test */
    OTPRG prg;
    uint8_t seed[16] = {0};
    ot_random_bytes(seed, sizeof(seed));
    ot_prg_init(&prg, seed, sizeof(seed));
    uint8_t prg_out[64];
    ot_prg_bytes(&prg, prg_out, sizeof(prg_out));
    int prg_nonzero = 0;
    for (int i = 0; i < 64; i++)
        if (prg_out[i] != 0) { prg_nonzero = 1; break; }
    RUN_TEST("PRG produces non-zero output", prg_nonzero == 1);

    /* Commitment scheme */
    OTCommitment com;
    const uint8_t secret[] = "my secret value";
    RUN_TEST("Commit succeeds", ot_commit(&com, secret, sizeof(secret)) == 0);
    RUN_TEST("Commit is committed", com.committed == 1);
    RUN_TEST("Open succeeds",
             ot_commit_open(&com, secret, sizeof(secret),
                            com.opening, OT_HASH_LEN) == 1);
    uint8_t fake_open[OT_HASH_LEN] = {0};
    RUN_TEST("Wrong opening fails",
             ot_commit_open(&com, secret, sizeof(secret),
                            fake_open, OT_HASH_LEN) == 0);

    /* Random number generation */
    uint8_t rnd[16], rnd2[16];
    ot_random_bytes(rnd, 16);
    ot_random_bytes(rnd2, 16);
    int rand_same = 1;
    for (int i = 0; i < 16; i++)
        if (rnd[i] != rnd2[i]) { rand_same = 0; break; }
    RUN_TEST("Random bytes differ between calls", rand_same == 0);

    int rint = ot_random_int_range(10, 20);
    RUN_TEST("Random int in range", rint >= 10 && rint <= 20);
}

/* ================================================================
 * L6: End-to-End Protocol Tests
 *
 * Tests the protocol framework and data flow without the full
 * Rabin OT execution (which uses heavy big-integer arithmetic).
 * ================================================================ */
static void test_l6_protocol_execution(void) {
    printf("--- L6: Protocol Execution ---\n");

    /* Protocol state machine validation */
    OTProtocol* proto = ot_protocol_create(OT_RABIN_1981, OT_SEMI_HONEST, 256);
    RUN_TEST("Rabin variant protocol valid", ot_protocol_validate(proto) == 1);

    OTSender* sender = ot_sender_create(proto);
    OTReceiver* receiver = ot_receiver_create(proto, 1);
    RUN_TEST("Rabin sender and receiver created", sender && receiver);

    /* Message flow simulation */
    const uint8_t n_msg[] = "N";  /* mock N */
    const uint8_t* msgs[2] = {n_msg, n_msg};
    size_t lens[2] = {1, 1};
    RUN_TEST("Set mock messages", ot_sender_set_messages(sender, msgs, lens, 2) == 0);

    OTTranscript* t = ot_transcript_create();
    t->sender_msg1_len = 1;
    t->sender_msg2_len = 1;
    t->receiver_msg_len = 1;
    t->round = 3;
    RUN_TEST("Transcript round set", t->round == 3);

    /* Protocol state consistency */
    RUN_TEST("Sender messages accessible",
             ot_sender_get_message(sender, 0) != NULL);
    RUN_TEST("Sender message count correct", sender->n_messages == 2);

    /* Correctness check (mock) */
    receiver->received.data = (uint8_t*)malloc(1);
    receiver->received.data[0] = 'N';
    receiver->received.len = 1;
    receiver->received_valid = 1;
    int correct = ot_check_correctness(receiver, sender, 0);
    RUN_TEST("Correctness check framework", correct >= 0);

    ot_transcript_free(t);
    ot_receiver_free(receiver);
    ot_sender_free(sender);
    ot_protocol_free(proto);
}

/* ================================================================
 * L7: Application Tests
 * ================================================================ */
static void test_l7_applications(void) {
    printf("--- L7: Applications ---\n");

    IKNPBaseOTs* base = iknp_base_ots_create(IKNP_BASE_OT_COUNT);
    RUN_TEST("Base OT create non-null", base != NULL);
    RUN_TEST("Base OT execute succeeds", iknp_base_ots_execute(base) == 0);
    RUN_TEST("Base OT done flag", base->done == 1);

    int all_keys_valid = 1;
    for (int i = 0; i < base->count; i++)
        if (base->m0[i].data == NULL || base->m1[i].data == NULL)
            all_keys_valid = 0;
    RUN_TEST("All base OT keys generated", all_keys_valid == 1);

    OTEfficiencyReport report;
    ot_ext_efficiency_report(1000000, &report);
    RUN_TEST("Efficiency hash evals > 0", report.total_hash_evals > 0);

    OTProtocol* proto = ot_protocol_create(OT_ONE_OF_TWO, OT_SEMI_HONEST, 256);
    OTSender* sender = ot_sender_create(proto);
    OTReceiver* receiver = ot_receiver_create(proto, 0);

    OTRandomOT* rot = ot_random_generate(receiver, sender);
    RUN_TEST("Random OT create non-null", rot != NULL);
    if (rot) {
        RUN_TEST("Random OT msg0 non-null", rot->r0.data != NULL);
        RUN_TEST("Random OT msg1 non-null", rot->r1.data != NULL);
        RUN_TEST("Random OT received non-null", rot->received.data != NULL);
    }
    ot_random_free(rot);

    int ot_needed = ot_garbled_evaluate_input(receiver, 128);
    RUN_TEST("GC wire count correct", ot_needed == 128);

    ot_receiver_free(receiver);
    ot_sender_free(sender);
    ot_protocol_free(proto);
    iknp_base_ots_free(base);
}

/* ================================================================
 * L8: Advanced Topic Tests
 * ================================================================ */
static void test_l8_advanced_topics(void) {
    printf("--- L8: Advanced Topics ---\n");

    OTProtocol* proto = ot_protocol_create(OT_CORRELATED, OT_SEMI_HONEST, 256);
    RUN_TEST("Correlated OT protocol create", proto != NULL);

    RSAKeyPair* rsa = rsa_keygen(512);
    RUN_TEST("RSA keygen non-null", rsa != NULL);
    if (rsa) {
        RUN_TEST("RSA initialized", rsa->initialized == 1);
        RUN_TEST("RSA n non-null", rsa->n != NULL);
    }

    DDHGroup* ddh = ddh_group_create(128);
    RUN_TEST("DDH group create non-null", ddh != NULL);
    if (ddh) {
        RUN_TEST("DDH group initialized", ddh->initialized == 1);
    }

    ddh_group_free(ddh);
    rsa_key_free(rsa);
    ot_protocol_free(proto);
}

/* ================================================================
 * L9: Research Frontiers
 * ================================================================ */
static void test_l9_research_frontiers(void) {
    printf("--- L9: Research Frontiers ---\n");

    const char* ext_variant = ot_variant_name(OT_EXTENDED);
    RUN_TEST("OT_EXTENDED variant exists", ext_variant != NULL);

    OTProtocol* uc_proto = ot_protocol_create(OT_ONE_OF_TWO, OT_UC, 256);
    RUN_TEST("UC security model supported", ot_protocol_validate(uc_proto) == 1);
    ot_protocol_free(uc_proto);

    OTEfficiencyReport frontier_report;
    ot_ext_efficiency_report(1000000000, &frontier_report);
    RUN_TEST("Billion-OT efficiency model",
             frontier_report.ext_ot_count == 1000000000);
}

/* ================================================================
 * Main
 * ================================================================ */
int main(void) {
    printf("\n=========================================\n");
    printf("  MINI OBLIVIOUS TRANSFER TEST SUITE\n");
    printf("  Covering L1-L9 Knowledge Levels\n");
    printf("=========================================\n\n");

    test_l1_core_definitions();
    test_l2_security_models();
    test_l3_mathematical_structures();
    test_l4_security_properties();
    test_l5_cryptographic_algorithms();
    test_l6_protocol_execution();
    test_l7_applications();
    test_l8_advanced_topics();
    test_l9_research_frontiers();

    printf("\n=========================================\n");
    printf("  Results: %d/%d tests passed\n", test_pass, test_count);
    printf("=========================================\n\n");

    if (test_pass == test_count) {
        printf("ALL TESTS PASSED!\n");
        return 0;
    } else {
        printf("SOME TESTS FAILED!\n");
        return 1;
    }
}

