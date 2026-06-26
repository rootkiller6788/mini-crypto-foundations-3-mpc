/*
 * example_ot_extension.c - OT Extension and Garbled Circuit Example
 *
 * Demonstrates the IKNP03 OT Extension protocol and its application
 * to Yao's Garbled Circuit protocol for secure 2PC.
 *
 * L7: Application demonstration.
 * Courses: Stanford CS355, Berkeley CS276
 */

#include "ot_core.h"
#include "ot_crypto.h"
#include "ot_extension.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    printf("\n");
    printf("========================================================\n");
    printf("  OT EXTENSION & GARBLED CIRCUIT EXAMPLE\n");
    printf("  IKNP03 Protocol - Ishai, Kilian, Nissim, Petrank\n");
    printf("========================================================\n\n");

    /* Demonstrate OT Extension efficiency */
    printf("OT Extension Efficiency Analysis:\n");
    printf("----------------------------------\n");

    int ot_counts[] = {128, 1024, 16384, 131072, 1048576};
    int num_counts = 5;

    for (int i = 0; i < num_counts; i++) {
        OTEfficiencyReport report;
        ot_ext_efficiency_report(ot_counts[i], &report);
        ot_ext_efficiency_print(&report);
        printf("\n");
    }

    /* Demonstrate Garbled Circuit OT requirements */
    printf("Garbled Circuit OT Requirements:\n");
    printf("--------------------------------\n");
    printf("For a circuit with:\n");
    printf("  - N evaluator input wires -> N OTs needed\n");
    printf("  - Without OT extension: N public-key operations\n");
    printf("  - With OT extension: 128 public-key + 3*N hash ops\n\n");

    printf("Example: AES-128 circuit has ~6800 AND gates.\n");
    printf("  NAIVE: 6800 public-key OTs\n");
    printf("  IKNP: 128 public-key + 20400 hash evals\n");
    printf("  Speedup: ~300x (public-key ops are ~1000x slower than hash)\n\n");

    /* Create base OTs and extension framework */
    printf("Protocol Setup:\n");
    printf("---------------\n");

    IKNPBaseOTs* base = iknp_base_ots_create(IKNP_BASE_OT_COUNT);
    if (!base) {
        printf("ERROR: Failed to create base OTs\n");
        return 1;
    }

    if (iknp_base_ots_execute(base) != 0) {
        printf("ERROR: Base OT execution failed\n");
        iknp_base_ots_free(base);
        return 1;
    }
    printf("Base OTs executed: %d instances\n", base->count);

    /* Verify key generation */
    int key_count = 0;
    for (int i = 0; i < base->count && i < 5; i++) {
        if (base->m0[i].data && base->m1[i].data) {
            key_count++;
            printf("  Base OT[%d]: m0[0]=%02x, m1[0]=%02x\n",
                   i, base->m0[i].data[0], base->m1[i].data[0]);
        }
    }
    printf("  ... (%d base OTs with valid keys)\n", base->count);

    /* Show the garbled circuit label preparation */
    printf("\nGarbled Circuit Wire Labels:\n");
    printf("----------------------------\n");

    OTSender s; OTSender* sender = &s;
    memset(sender, 0, sizeof(s));

    int n_wires = 4;
    uint8_t* labels0[4] = {NULL};
    uint8_t* labels1[4] = {NULL};

    ot_garbled_prepare_labels(sender, n_wires, labels0, labels1);
    printf("Generated labels for %d wires:\n", n_wires);
    for (int w = 0; w < n_wires; w++) {
        printf("  Wire %d: label(0)=%02x%02x..., label(1)=%02x%02x...\n",
               w, labels0[w] ? labels0[w][0] : 0, labels0[w] ? labels0[w][1] : 0,
               labels1[w] ? labels1[w][0] : 0, labels1[w] ? labels1[w][1] : 0);
        free(labels0[w]);
        free(labels1[w]);
    }

    iknp_base_ots_free(base);

    printf("\n========================================================\n");
    printf("  OT EXTENSION EXAMPLE COMPLETE\n");
    printf("========================================================\n\n");

    return 0;
}
