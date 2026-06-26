/**
 * example_coin_tossing.c -- UC-secure coin-tossing example
 *
 * Demonstrates multi-party coin-tossing via commit-and-reveal.
 * Knowledge points: L6 canonical problem, L4 Cleve bound.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include "../include/uc_framework.h"
#include "../include/uc_protocols.h"

int main(void) {
    printf("====================================\n");
    printf("  UC-Secure Coin-Tossing Example\n");
    printf("====================================\n\n");
    uc_framework_init(128, 40);

    const uint32_t N = 4;
    UC_ProtocolCoinToss coin;
    UC_SessionID sid;
    uc_sid_create(&sid, (const uint8_t*)"coin-session", 12, 0);
    uc_proto_coin_init(&coin, N, sid);
    printf("Parties: %u participants\n", N);

    printf("\nPhase 1: Commit\n");
    uint8_t bits[4] = {1, 0, 1, 1};
    for (uint32_t i = 0; i < N; i++) {
        if (uc_proto_coin_commit(&coin, i, bits[i]))
            printf("  Party %u committed to bit %u\n", i, bits[i]);
    }

    printf("\nPhase 2: Open\n");
    for (uint32_t i = 0; i < N; i++) {
        if (uc_proto_coin_open(&coin, i, bits[i]))
            printf("  Party %u opened bit %u\n", i, bits[i]);
    }

    if (uc_proto_coin_is_complete(&coin)) {
        uint8_t result = uc_proto_coin_result(&coin);
        printf("\nResult: XOR = %u\n", result);
        uint8_t expected = 1 ^ 0 ^ 1 ^ 1;
        printf("Expected: %u, %s\n", expected,
               result == expected ? "CORRECT" : "WRONG");
    }

    printf("\n--- Cheating Detection ---\n");
    UC_ProtocolCoinToss coin2;
    uc_proto_coin_init(&coin2, 2, sid);
    uc_proto_coin_commit(&coin2, 0, 0);
    uc_proto_coin_commit(&coin2, 1, 1);
    bool cheat = !uc_proto_coin_open(&coin2, 0, 1);
    printf("Cheating detected: %s\n", cheat ? "YES" : "NO");

    uc_framework_cleanup();
    printf("\nExample complete.\n");
    return 0;
}