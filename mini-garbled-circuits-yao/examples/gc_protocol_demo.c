/*
 * gc_protocol_demo.c - Full Garbled Circuit Protocol Walkthrough
 *
 * Walks through each step of Yao's garbled circuit protocol
 * with verbose output, demonstrating the internal workings.
 *
 * Courses: Stanford CS355, MIT 6.875, Berkeley CS276, Princeton COS 551
 */

#include "garbled_circuit.h"
#include "boolean_circuit.h"
#include "wire_label.h"
#include "garbled_gate.h"
#include "crypto_primitives.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    printf("=== Yao's Garbled Circuit Protocol Walkthrough ===\n\n");

    /* Build a simple AND circuit: Alice(a=1), Bob(b=1) -> output=1 */
    BooleanCircuit and_circuit = bc_create_nway_and(2);
    printf("Step 0: Circuit created (2-input AND)\n");
    bc_print_stats(&and_circuit);

    printf("\nStep 1: Garbler creates garbled circuit\n");
    BooleanCircuit* bc = (BooleanCircuit*)malloc(sizeof(BooleanCircuit));
    memcpy(bc, &and_circuit, sizeof(BooleanCircuit));
    Garbler* garbler = gc_garbler_create(bc, GARBLE_PNP);
    printf("  Garbling mode: Point-and-Permute\n");

    printf("\nStep 2: Garbler generates wire labels\n");
    gc_generate_wire_labels(garbler);
    GarbledCircuit* gc = garbler->gc;
    printf("  Generated %d wire encoding pairs\n", gc->num_wire_encodings);

    /* Show wire labels */
    for (int w = 0; w < bc->num_wires; w++) {
        char hex0[65], hex1[65];
        wl_to_hex(&gc->wire_encodings[w].enc0.label, hex0);
        wl_to_hex(&gc->wire_encodings[w].enc1.label, hex1);
        printf("  Wire %d: 0->%s... (sel=%d)  1->%s... (sel=%d)\n",
               w, hex0, gc->wire_encodings[w].enc0.select_bit,
               hex1, gc->wire_encodings[w].enc1.select_bit);
    }

    printf("\nStep 3: Garbler encrypts all gates\n");
    gc_garble_all_gates(garbler);
    printf("  Created %d garbled tables\n", gc->num_tables);
    printf("  Non-free gates: %d\n", gc_num_nonfree_gates(gc));
    printf("  Total GC size: %lld bytes\n", gc_total_size(gc));

    printf("\nStep 4: Garbler sends its input labels\n");
    gc_garbler_set_inputs(garbler,
        (int[]){0}, (int[]){1}, 1);  /* Alice's input: wire 0, value 1 */
    int num_labels = 0;
    WireEncoding* garbler_labels = gc_get_garbler_input_labels(garbler, &num_labels);
    printf("  Alice sends 1 label (value=1 on wire 0)\n");

    printf("\nStep 5: Bob receives the garbled circuit\n");
    Evaluator* evaluator = gc_evaluator_create(gc);
    gc_evaluator_receive_garbler_inputs(evaluator, garbler_labels, num_labels);
    free(garbler_labels);

    /* Bob gets his input label via OT (simulated) */
    gc_evaluator_set_inputs(evaluator,
        (int[]){1}, (int[]){1}, 1);  /* Bob's input: wire 1, value 1 */
    evaluator->wire_labels[1] = wl_encode_boolean(1, &gc->wire_encodings[1]);
    printf("  Bob obtains his input label via OT (value=1 on wire 1)\n");

    printf("\nStep 6: Bob evaluates the garbled circuit\n");
    gc_evaluate(evaluator);
    printf("  Evaluation complete\n");

    /* Show all labels Bob knows */
    for (int w = 0; w < bc->num_wires; w++) {
        WireLabel* lbl = &evaluator->wire_labels[w].label;
        WireLabel zero;
        wl_clear(&zero);
        if (!wl_equal(lbl, &zero)) {
            char hex[65];
            wl_to_hex(lbl, hex);
            int sel = evaluator->wire_labels[w].select_bit;
            printf("  Wire %d: %s... (sel=%d)\n", w, hex, sel);
        }
    }

    printf("\nStep 7: Output decoding\n");
    WireEncodingPair out_enc = gc->wire_encodings[bc->output_wires[0]];
    int result = wl_decode_boolean(
        &evaluator->wire_labels[bc->output_wires[0]], &out_enc);
    printf("  Decoded output: %d\n", result);
    printf("  (Alice's private input was 1, Bob's was 1)\n");
    printf("  (Neither party learned the other's input!)\n");

    gc_evaluator_free(evaluator);
    gc_garbler_free(garbler);

    printf("\n=== Protocol completed successfully ===\n");
    return 0;
}