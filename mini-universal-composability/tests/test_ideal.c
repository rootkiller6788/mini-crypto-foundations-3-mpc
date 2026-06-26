/**
 * test_ideal.c -- Tests for UC ideal functionalities
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "../include/uc_framework.h"
#include "../include/uc_ideal.h"

static int passed = 0, run = 0;
#define T(n) do { run++; printf("  %s ... ", n); } while(0)
#define P() do { passed++; printf("PASS\n"); } while(0)

static void test_crs(void) {
    T("crs_init_and_generate");
    UC_IdealCRS crs;
    UC_SessionID sid;
    uc_sid_create(&sid, (const uint8_t*)"test-crs", 8, 0);
    uc_crs_init(&crs, sid);

    assert(!crs.generated);
    uc_crs_generate(&crs, 12345);
    assert(crs.generated);
    assert(crs.crs_len == UC_CRS_MAX_LENGTH);

    uint8_t out[UC_CRS_MAX_LENGTH];
    uint32_t len;
    assert(uc_crs_get(&crs, out, &len));
    assert(len == UC_CRS_MAX_LENGTH);

    uc_crs_register_party(&crs);
    uc_crs_register_party(&crs);
    assert(uc_crs_party_count(&crs) == 2);

    uc_crs_mark_delivered(&crs, 0);
    assert(uc_crs_is_delivered(&crs, 0));
    assert(!uc_crs_is_delivered(&crs, 1));
    P();
}

static void test_ot(void) {
    T("ot_complete_flow");
    UC_IdealOT ot;
    UC_PartyID sender, receiver;
    UC_SessionID sid;
    uc_pid_create(&sender, 0, "Sender");
    uc_pid_create(&receiver, 1, "Receiver");
    uc_sid_create(&sid, (const uint8_t*)"test-ot", 7, 0);
    uc_ot_init(&ot, sender, receiver, sid);

    uint8_t m0[] = "Message Zero";
    uint8_t m1[] = "Message One!!";
    assert(uc_ot_sender_input(&ot, m0, m1, 12));
    assert(uc_ot_receiver_input(&ot, 0));

    uint8_t output[UC_OT_MAX_MSG_LEN];
    assert(uc_ot_deliver(&ot, output));
    assert(memcmp(output, m0, 12) == 0);
    assert(uc_ot_is_complete(&ot));
    P();
}

static void test_commitment(void) {
    T("commitment_flow");
    UC_IdealCommitment com;
    UC_PartyID sender, receiver;
    UC_SessionID sid;
    uc_pid_create(&sender, 0, "S");
    uc_pid_create(&receiver, 1, "R");
    uc_sid_create(&sid, (const uint8_t*)"test-com", 8, 0);
    uc_com_init(&com, sender, receiver, sid);

    assert(uc_com_get_phase(&com) == UC_COM_IDLE);

    const uint8_t val[] = "MySecret123";
    assert(uc_com_commit(&com, val, 11));
    assert(uc_com_is_committed(&com));
    assert(uc_com_get_phase(&com) == UC_COM_COMMITTED);

    uint8_t out[256];
    uint32_t olen;
    assert(uc_com_open(&com, out, &olen));
    assert(olen == 11);
    assert(memcmp(out, val, 11) == 0);
    P();
}

static bool always_true_relation(const uint8_t *stmt, uint32_t slen,
                                   const uint8_t *wit, uint32_t wlen) {
    (void)stmt; (void)slen; (void)wit; (void)wlen;
    return true;
}

static void test_zk(void) {
    T("zk_proof");
    UC_IdealZK zk;
    UC_PartyID prover, verifier;
    UC_SessionID sid;
    uc_pid_create(&prover, 0, "P");
    uc_pid_create(&verifier, 1, "V");
    uc_sid_create(&sid, (const uint8_t*)"test-zk", 7, 0);
    uc_zk_init(&zk, prover, verifier, sid);

    bool result;
    assert(uc_zk_prove(&zk, (const uint8_t*)"stmt", 4,
                       (const uint8_t*)"wit", 3,
                       always_true_relation));
    assert(uc_zk_get_result(&zk, &result));
    P();
}

static void test_broadcast(void) {
    T("broadcast");
    UC_IdealBroadcast bc;
    UC_PartyID sender;
    UC_SessionID sid;
    uc_pid_create(&sender, 0, "S");
    uc_sid_create(&sid, (const uint8_t*)"test-bc", 7, 0);
    uc_bc_init(&bc, sender, 3, sid);

    const uint8_t msg[] = "Important announcement";
    assert(uc_bc_send(&bc, msg, 22));
    assert(uc_bc_all_delivered(&bc));

    uint8_t out[512];
    uint32_t olen;
    assert(uc_bc_deliver_to(&bc, 0, out, &olen));
    assert(olen == 22);
    P();
}

static void test_smt(void) {
    T("smt");
    UC_IdealSMT smt;
    UC_PartyID s, r;
    UC_SessionID sid;
    uc_pid_create(&s, 0, "S");
    uc_pid_create(&r, 1, "R");
    uc_sid_create(&sid, (const uint8_t*)"test-smt", 8, 0);
    uc_smt_init(&smt, s, r, sid);

    const uint8_t msg[] = "Secret message";
    assert(uc_smt_send(&smt, msg, 14));

    uint8_t out[1024];
    uint32_t olen;
    assert(uc_smt_receive(&smt, out, &olen));
    assert(olen == 14);
    P();
}

static void test_coin(void) {
    T("coin");
    UC_IdealCoin coin;
    UC_SessionID sid;
    uc_sid_create(&sid, (const uint8_t*)"test-coin", 9, 0);
    uc_coin_init(&coin, 3, sid);

    for (uint32_t i = 0; i < 3; i++)
        assert(uc_coin_invoke(&coin, i));
    assert(coin.generated);

    uint8_t val;
    assert(uc_coin_get(&coin, &val));
    P();
}

int main(void) {
    printf("=== UC Ideal Functionalities Tests ===\n");
    uc_framework_init(128, 40);
    test_crs();
    test_ot();
    test_commitment();
    test_zk();
    test_broadcast();
    test_smt();
    test_coin();
    uc_framework_cleanup();
    printf("=== %d/%d passed ===\n", passed, run);
    return (passed == run) ? 0 : 1;
}
