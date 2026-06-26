/**
 * example_commitment.c -- UC-secure commitment example
 *
 * Demonstrates: CRS setup, commit, open, verify, equivocation.
 * Shows the complete UC commitment workflow.
 */
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <assert.h>
#include <time.h>
#include "../include/uc_framework.h"
#include "../include/uc_protocols.h"

int main(void) {
    printf("====================================\n");
    printf("  UC-Secure Commitment Example\n");
    printf("====================================\n\n");

    uc_framework_init(128, 40);

    /* Setup CRS */
    UC_GroupParams gp;
    uc_group_init(&gp, true);
    printf("Group initialized: element_size=%u bytes, EC=%s\n",
           gp.element_bytes, gp.is_ec_group ? "yes" : "no");

    /* Generate CRS elements */
    uint8_t crs_g[UC_GROUP_ELEMENT_BYTES];
    uint8_t crs_h[UC_GROUP_ELEMENT_BYTES];
    uint8_t trapdoor[UC_GROUP_ELEMENT_BYTES];

    uc_prg_simple(0xCAFE1234, crs_g, UC_GROUP_ELEMENT_BYTES);
    uc_prg_simple(0xBABE5678, crs_h, UC_GROUP_ELEMENT_BYTES);
    uc_prg_simple(0xDEADBEEF, trapdoor, UC_GROUP_ELEMENT_BYTES);

    /* Initialize protocol */
    UC_ProtocolCommitment com;
    UC_PartyID sender, receiver;
    UC_SessionID sid;
    uc_pid_create(&sender, 0, "Alice");
    uc_pid_create(&receiver, 1, "Bob");
    uc_sid_create(&sid, (const uint8_t*)"com-session", 11, 0);
    uc_proto_com_init(&com, sender, receiver, sid);

    printf("Parties: Alice(PID=%u) and Bob(PID=%u)\n",
           sender.index, receiver.index);

    /* CRS setup */
    if (!uc_proto_com_setup(&com, crs_g, crs_h, trapdoor)) {
        printf("Setup failed!\n");
        return 1;
    }
    printf("CRS setup complete. Simulator has trapdoor: YES\n");

    /* Commit */
    const char *message = "Alice transfers 50 units to Bob";
    uint32_t mlen = (uint32_t)strlen(message);

    if (!uc_proto_com_commit(&com, (const uint8_t*)message, mlen)) {
        printf("Commit failed!\n");
        return 1;
    }
    printf("\nCommit phase:\n");
    printf("  Message: '%s'\n", message);
    printf("  Commitment: ");
    for (int i = 0; i < 16; i++) printf("%02x", com.commitment[i]);
    printf("...\n");

    /* Open */
    uint8_t opened[UC_COM_MAX_VALUE_LEN];
    uint32_t olen;
    if (!uc_proto_com_open(&com, opened, &olen)) {
        printf("Open failed!\n");
        return 1;
    }
    printf("\nOpen phase:\n");
    printf("  Revealed: '%.*s'\n", (int)olen, opened);

    /* Verify */
    bool valid = uc_proto_com_verify(&com);
    printf("  Verification: %s\n", valid ? "PASS" : "FAIL");

    /* Equivocation demo (simulator) */
    printf("\n--- Simulator Equivocates ---\n");
    UC_ProtocolCommitment com_sim;
    uc_proto_com_init(&com_sim, sender, receiver, sid);
    uc_proto_com_setup(&com_sim, crs_g, crs_h, trapdoor);
    uc_proto_com_commit(&com_sim, (const uint8_t*)message, mlen);

    const char *fake = "Alice transfers 1 unit to Bob";
    uint32_t flen = (uint32_t)strlen(fake);
    uc_proto_com_equivocate(&com_sim, (const uint8_t*)fake, flen);

    uint8_t faked[UC_COM_MAX_VALUE_LEN];
    uint32_t folen;
    uc_proto_com_open(&com_sim, faked, &folen);
    printf("  Equivocated to: '%.*s'\n", (int)folen, faked);
    printf("  Verification: %s\n",
           uc_proto_com_verify(&com_sim) ? "PASS" : "FAIL");

    uc_framework_cleanup();
    printf("\nExample complete.\n");
    return 0;
}
