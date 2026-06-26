/**
 * example_mpc.c -- UC-secure MPC (GMW protocol) example
 *
 * Two parties compute (a AND b) XOR (NOT c) securely.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "../include/uc_framework.h"
#include "../include/uc_protocols.h"

int main(void) {
    printf("====================================\n");
    printf("  UC-Secure MPC (GMW) Example\n");
    printf("====================================\n\n");
    uc_framework_init(128, 40);

    UC_ProtocolMPC mpc;
    UC_SessionID sid;
    uc_sid_create(&sid, (const uint8_t*)"mpc-session", 11, 0);
    uc_proto_mpc_init(&mpc, sid);

    UC_BooleanCircuit circ;
    uc_circuit_init(&circ, 2);
    uc_circuit_add_input(&circ, 0, 0);
    uc_circuit_add_input(&circ, 1, 1);
    uc_circuit_add_input(&circ, 0, 2);
    uc_circuit_add_and(&circ, 0, 1, 3);
    uc_circuit_add_not(&circ, 2, 4);
    uc_circuit_add_xor(&circ, 3, 4, 5);
    uc_circuit_add_output(&circ, 0, 5);
    uc_circuit_add_output(&circ, 1, 5);

    printf("Circuit: %u gates, %u wires\n", circ.num_gates, circ.num_wires);
    uc_proto_mpc_load_circuit(&mpc, &circ);

    uint8_t expected[8] = {1, 0, 1, 0, 1, 0, 0, 1};
    printf("\n a b c | exp got status\n ------+--------------\n");
    int all_pass = 1;

    for (int t = 0; t < 8; t++) {
        UC_ProtocolMPC mt;
        uc_proto_mpc_init(&mt, sid);
        uc_proto_mpc_load_circuit(&mt, &circ);

        uint8_t a = (t >> 2) & 1, b = (t >> 1) & 1, c = t & 1;
        uint8_t sa[16] = {a,0}, sb[16] = {b,0}, sc[16] = {c,0};
        uc_proto_mpc_set_input(&mt, 0, 0, sa);
        uc_proto_mpc_set_input(&mt, 1, 1, sb);
        uc_proto_mpc_set_input(&mt, 0, 2, sc);
        uc_proto_mpc_evaluate(&mt);

        uint8_t out[16];
        uc_proto_mpc_get_output(&mt, 5, out);
        uint8_t r = out[0] & 1;
        int ok = (r == expected[t]);
        if (!ok) all_pass = 0;
        printf(" %u %u %u |  %u   %u  %s\n", a, b, c, expected[t], r,
               ok ? "OK" : "FAIL");
    }
    printf("\nOverall: %s\n", all_pass ? "ALL PASS" : "SOME FAILURES");

    uc_framework_cleanup();
    return all_pass ? 0 : 1;
}