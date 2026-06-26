# Gap Report — Honest Majority vs Dishonest Majority MPC

## Missing Knowledge Points

### L8: Advanced Topics (3 gaps)
1. **Bivariate polynomial VSS** — Ben-Or, Goldwasser, Wigderson (1988) IT VSS using bivariate polynomials. Current implementation uses simplified VSS (Shamir-based without commitments).
   - Priority: Medium
   - Implementation difficulty: High (requires bivariate polynomial arithmetic)

2. **UC Framework (Canetti 2000+)** — Universal Composability framework for MPC composition. Current implementation models standalone security.
   - Priority: Medium
   - Implementation difficulty: High (requires formal composition proofs)

3. **SPDZ Online/Offline Phase** — Full preprocessing model with MAC-based malicious security (Damgard et al. 2012).
   - Priority: Low
   - Implementation difficulty: High (requires SHE or OT-based triple generation)

### L9: Research Frontiers (documented only)
1. **Post-quantum MPC** — LWE-based MPC constructions
2. **Information-theoretic garbled circuits** — IT garbling without cryptographic assumptions
3. **Constant-round MPC with optimal resilience**

## Addressed Gaps

All L1-L7 knowledge points are complete. The main gap areas (L8-L9) are advanced
topics that go beyond the core curriculum of the nine target universities.

## Gap Priority

All documented gaps are in L8/L9 (advanced/research), which are not required
for COMPLETE status per SKILL.md §6.1.
