/**
 * test_framework.c -- Tests for UC framework core
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <time.h>
#include "../include/uc_framework.h"

static int tests_run = 0;
static int tests_passed = 0;
#define TEST(name) do { tests_run++; printf("  TEST %s ... ", name); } while(0)
#define PASS() do { tests_passed++; printf("PASS\n"); } while(0)
#define FAIL(msg) do { printf("FAIL: %s\n", msg); } while(0)

static void test_sid_create_equal(void) {
    TEST("sid_create_equal");
    UC_SessionID a, b;
    uint8_t data[] = {0x01, 0x02, 0x03, 0x04};
    uc_sid_create(&a, data, 4, 0);
    uc_sid_create(&b, data, 4, 0);
    assert(uc_sid_equal(&a, &b));
    PASS();
}

static void test_sid_not_equal(void) {
    TEST("sid_not_equal");
    UC_SessionID a, b;
    uint8_t d1[] = {0x01, 0x02};
    uint8_t d2[] = {0x03, 0x04};
    uc_sid_create(&a, d1, 2, 0);
    uc_sid_create(&b, d2, 2, 0);
    assert(!uc_sid_equal(&a, &b));
    PASS();
}

static void test_sid_compare(void) {
    TEST("sid_compare");
    UC_SessionID a, b;
    uint8_t da[] = {0x00};
    uint8_t db[] = {0xFF};
    uc_sid_create(&a, da, 1, 0);
    uc_sid_create(&b, db, 1, 0);
    assert(uc_sid_compare(&a, &b) < 0);
    assert(uc_sid_compare(&b, &a) > 0);
    assert(uc_sid_compare(&a, &a) == 0);
    PASS();
}

static void test_pid_create_equal(void) {
    TEST("pid_create_equal");
    UC_PartyID a, b;
    uc_pid_create(&a, 5, "Alice");
    uc_pid_create(&b, 5, "Alice");
    assert(uc_pid_equal(&a, &b));
    PASS();
}

static void test_pid_not_equal(void) {
    TEST("pid_not_equal");
    UC_PartyID a, b;
    uc_pid_create(&a, 1, "Alice");
    uc_pid_create(&b, 2, "Bob");
    assert(!uc_pid_equal(&a, &b));
    PASS();
}

static void test_msg_create_and_inspect(void) {
    TEST("msg_create_and_inspect");
    UC_PartyID alice, bob;
    UC_SessionID sid;
    uint8_t siddata[] = "test-session";
    uc_pid_create(&alice, 0, "Alice");
    uc_pid_create(&bob, 1, "Bob");
    uc_sid_create(&sid, siddata, 12, 0);

    uint8_t payload[] = "hello UC";
    UC_Message msg;
    uc_msg_create(&msg, UC_MSG_PROTOCOL, alice, bob, sid, 3, payload, 8);

    assert(msg.type == UC_MSG_PROTOCOL);
    assert(msg.round == 3);
    assert(msg.payload_len == 8);
    assert(uc_msg_is_for(&msg, &bob));
    assert(uc_msg_in_session(&msg, &sid));
    assert(!uc_msg_is_for(&msg, &alice));
    PASS();
}

static void test_env_init_and_input(void) {
    TEST("env_init_and_input");
    UC_Environment env;
    UC_PartyID env_pid;
    UC_SessionID sid;
    uc_pid_create(&env_pid, 10, "environment");
    uint8_t sd[] = "test-env";
    uc_sid_create(&sid, sd, 7, 0);
    uc_env_init(&env, env_pid, sid);

    assert(env.pid.index == 10);
    assert(env.outputs_seen == 0);

    UC_PartyID target;
    UC_Message msg;
    bool has_input = uc_env_next_input(&env, &target, &msg);
    assert(has_input);
    assert(msg.type == UC_MSG_INPUT);
    PASS();
}

static void test_env_output(void) {
    TEST("env_output");
    UC_Environment env;
    UC_PartyID pid;
    UC_SessionID sid;
    uc_pid_create(&pid, 0, "env");
    uint8_t sd[] = "test-env2";
    uc_sid_create(&sid, sd, 8, 0);
    uc_env_init(&env, pid, sid);

    UC_PartyID alice;
    uc_pid_create(&alice, 1, "Alice");
    uint8_t payload[] = "output123";
    UC_Message out;
    uc_msg_create(&out, UC_MSG_OUTPUT, alice, pid, sid, 1, payload, 9);
    uc_env_receive_output(&env, &out);
    assert(env.outputs_seen == 1);
    PASS();
}

static void test_corruption(void) {
    TEST("corruption");
    UC_CorruptionState cs;
    uc_corruption_init(&cs, UC_CORRUPT_MALICIOUS);
    assert(!cs.is_corrupted);
    assert(cs.model == UC_CORRUPT_MALICIOUS);

    UC_PartyID adv;
    uc_pid_create(&adv, 0, "adversary");
    uc_corruption_record(&cs, adv, 5);
    assert(cs.is_corrupted);
    assert(cs.corrupt_round == 5);
    assert(uc_corruption_reveals_state(&cs));
    PASS();
}

static void test_stats(void) {
    TEST("stats");
    UC_ExecutionStats stats;
    uc_stats_init(&stats);
    assert(stats.total_messages == 0);

    UC_PartyID a, b;
    UC_SessionID sid;
    uc_pid_create(&a, 0, "A");
    uc_pid_create(&b, 1, "B");
    uint8_t sd[] = "stats";
    uc_sid_create(&sid, sd, 5, 0);

    UC_Message msg;
    uc_msg_create(&msg, UC_MSG_CORRUPT, a, b, sid, 7, NULL, 0);
    uc_stats_update(&stats, &msg, 1000);
    assert(stats.total_messages == 1);
    assert(stats.corruptions_done == 1);
    assert(stats.total_rounds == 7);
    PASS();
}

static void test_stat_dist(void) {
    TEST("stat_dist");
    UC_StatisticalDistance sd;
    uc_stat_dist_init(&sd);
    assert(sd.samples == 0);

    /* Record identical outputs */
    for (int i = 0; i < 20; i++)
        uc_stat_dist_record(&sd, true, true);
    assert(sd.samples == 20);
    assert(sd.running_avg < 0.1);

    UC_DistinguishResult r = uc_stat_dist_conclude(&sd, 128);
    assert(r == UC_INDISTINGUISHABLE);
    PASS();
}

static void test_hash_fnv1a(void) {
    TEST("hash_fnv1a");
    uint32_t h1 = uc_hash_fnv1a("hello", 5);
    uint32_t h2 = uc_hash_fnv1a("hello", 5);
    uint32_t h3 = uc_hash_fnv1a("world", 5);
    assert(h1 == h2);
    assert(h1 != h3);
    PASS();
}

static void test_prg_simple(void) {
    TEST("prg_simple");
    uint8_t buf1[32], buf2[32];
    uc_prg_simple(42, buf1, 32);
    uc_prg_simple(42, buf2, 32);
    assert(memcmp(buf1, buf2, 32) == 0);

    uc_prg_simple(43, buf2, 32);
    assert(memcmp(buf1, buf2, 32) != 0);
    PASS();
}

static void test_negligible(void) {
    TEST("negligible");
    assert(uc_is_negligible(0.0, 128));
    assert(!uc_is_negligible(0.5, 128));
    assert(uc_is_negligible(1e-20, 128));
    PASS();
}

static void test_msg_is_for_false(void) {
    TEST("msg_is_for_false");
    UC_PartyID a, b, c;
    UC_SessionID sid;
    uc_pid_create(&a, 0, "A");
    uc_pid_create(&b, 1, "B");
    uc_pid_create(&c, 2, "C");
    uint8_t sd[] = "test";
    uc_sid_create(&sid, sd, 4, 0);

    UC_Message msg;
    uc_msg_create(&msg, UC_MSG_PROTOCOL, a, b, sid, 1, NULL, 0);
    assert(!uc_msg_is_for(&msg, &c));
    PASS();
}

int main(void) {
    printf("=== UC Framework Tests ===\n");
    uc_framework_init(128, 40);

    test_sid_create_equal();
    test_sid_not_equal();
    test_sid_compare();
    test_pid_create_equal();
    test_pid_not_equal();
    test_msg_create_and_inspect();
    test_env_init_and_input();
    test_env_output();
    test_corruption();
    test_stats();
    test_stat_dist();
    test_hash_fnv1a();
    test_prg_simple();
    test_negligible();
    test_msg_is_for_false();

    uc_framework_cleanup();
    printf("\n=== Results: %d/%d tests passed ===\n", tests_passed, tests_run);
    return (tests_passed == tests_run) ? 0 : 1;
}
