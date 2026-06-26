# Course Tree -- mini-secret-sharing-shamir

## Prerequisites
- Basic finite field theory: GF(p) arithmetic
- Polynomial algebra: degree, evaluation, interpolation
- Modular arithmetic
- Information theory: entropy, perfect secrecy
- Basic combinatorics: binomial coefficients

## Dependents
- mini-crypto-foundations-3-mpc (parent module)
  - Secure multi-party computation protocols
  - Verifiable secret sharing
  - Threshold cryptography

## Learning Path

GF(p) arithmetic
  -> Polynomial operations
    -> Lagrange interpolation
      -> Shamir secret sharing
        -> Access structures
          -> INS construction
            -> LSSS
              -> MPC applications
        -> VSS
          -> Threshold cryptography

## Key Dependencies

gf_poly.h/c (foundation)
  <- lagrange.h/c
    <- shamir.h/c
      <- threshold.h/c

## Research Frontiers
- Ramp schemes
- Homomorphic secret sharing
- Quantum secret sharing
- Multi-linear maps
