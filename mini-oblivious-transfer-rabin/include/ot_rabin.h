/*
 * ot_rabin.h ? Rabin's Original Oblivious Transfer (1981)
 *
 * Rabin's OT protocol is based on the quadratic residuosity assumption
 * or equivalently the hardness of factoring Blum integers.
 *
 * L1 - Definition:
 *   Rabin OT: Sender has a secret bit b. Sender sends an encryption of b
 *   to Receiver. Receiver can decrypt with probability 1/2. Sender does not
 *   learn whether decryption succeeded. Receiver learns nothing about b
 *   when decryption fails.
 *
 * L3 - Mathematical Structures:
 *   - Blum integer: N = p * q where p, q are primes, p ? q ? 3 (mod 4)
 *   - Quadratic residue modulo N
 *   - Jacobi symbol (+1 or -1)
 *   - Square root modulo composite (hard without factorization)
 *
 * L4 - Fundamental Theorem:
 *   Rabin OT is secure under the factoring assumption:
 *   If Receiver can learn b with probability > 1/2 + negl, then
 *   Receiver can factor Blum integers.
 *
 * Protocol (L5):
 *   1. Sender generates Blum integer N = p*q, sends N to Receiver
 *   2. Receiver picks random x ? Z_N^*, sends y = x^2 mod N to Sender
 *   3. Sender computes z = sqrt(y) mod N (using p, q), sends z to Receiver
 *   4. With probability 1/2: x == +/-z ? no new info
 *      With probability 1/2: x == +/-e*z where e is non-trivial sqrt of 1
 *        ? Receiver learns factors ? can decrypt the bit
 *   5. Sender encrypts bit b using N: c = (-1)^b * ENC(key)
 *
 * Alternative formulation (simplified for exposition):
 *   Sender picks Blum N, computes s = ENC_N(b)
 *   Receiver tries to compute s^(phi(N)/4) mod N
 *   Receiver succeeds iff Jacobi symbol allows
 *
 * Reference: Rabin, "How to Exchange Secrets by Oblivious Transfer" (1981)
 * Courses: MIT 6.857, Berkeley CS276, Stanford CS355
 */

#ifndef OT_RABIN_H
#define OT_RABIN_H

#include "ot_core.h"
#include <stdint.h>

/* -- Rabin Protocol Parameters -- */
#define RABIN_BLUM_BITS    64   /* Demo: 32-bit primes; production: 2048 */
#define RABIN_PQ_BITS      32   /* Demo prime size */
#define RABIN_MAX_RAND    128

/* -- Blum Integer Structure (L3) -- */
typedef struct {
    uint8_t* N;        /* N = p * q */
    size_t   N_len;    /* byte length */
    uint8_t* p;        /* prime p ? 3 mod 4 */
    size_t   p_len;
    uint8_t* q;        /* prime q ? 3 mod 4 */
    size_t   q_len;
    uint8_t* phi_N;    /* phi(N) = (p-1)(q-1) */
    size_t   phi_len;
    int      is_valid;
} BlumInteger;

/* -- Rabin OT Sender State -- */
typedef struct {
    BlumInteger blum;
    uint8_t     secret_bit;
    uint8_t*    x_squared;   /* y = x^2 mod N from receiver */
    size_t      xs_len;
    uint8_t*    sqrt_y;      /* z = sqrt(y) mod N */
    size_t      sqrt_len;
    uint8_t*    encrypted_bit;
    size_t      enc_len;
} RabinSender;

/* -- Rabin OT Receiver State -- */
typedef struct {
    BlumInteger  blum;        /* N received from sender */
    uint8_t*     x;           /* random x ? Z_N^* */
    size_t       x_len;
    uint8_t*     y;           /* y = x^2 mod N */
    size_t       y_len;
    uint8_t*     sqrt_y;      /* sqrt received from sender */
    size_t       sqrt_len;
    uint8_t      received_bit;
    int          transfer_success;
} RabinReceiver;

/* -- Rabin Protocol API -- */

/* Blum integer operations (L3, L5) */
BlumInteger* blum_generate(int bits);
BlumInteger* blum_from_primes(const uint8_t* p, size_t p_len,
                               const uint8_t* q, size_t q_len);
void         blum_free(BlumInteger* blum);
int          blum_validate(const BlumInteger* blum);
int          blum_is_quadratic_residue(const BlumInteger* blum,
                                        const uint8_t* a, size_t a_len);
int          blum_jacobi(const BlumInteger* blum,
                          const uint8_t* a, size_t a_len);

/* Modular arithmetic on big integers (L3) */
int  bn_mod_mul(uint8_t* result, size_t* res_len,
                const uint8_t* a, size_t a_len,
                const uint8_t* b, size_t b_len,
                const uint8_t* mod, size_t mod_len);
int  bn_mod_exp(uint8_t* result, size_t* res_len,
                const uint8_t* base, size_t base_len,
                const uint8_t* exp, size_t exp_len,
                const uint8_t* mod, size_t mod_len);
int  bn_mod_sqrt(uint8_t* result, size_t* res_len,
                 const uint8_t* a, size_t a_len,
                 const BlumInteger* blum);
int  bn_gcd(uint8_t* result, size_t* res_len,
            const uint8_t* a, size_t a_len,
            const uint8_t* b, size_t b_len);
int  bn_is_zero(const uint8_t* a, size_t len);
int  bn_is_one(const uint8_t* a, size_t len);
int  bn_compare(const uint8_t* a, size_t a_len,
                const uint8_t* b, size_t b_len);
void bn_random(uint8_t* buf, size_t len);
void bn_random_mod(uint8_t* buf, size_t len,
                   const uint8_t* mod, size_t mod_len);

/* Rabin OT sender */
RabinSender* rabin_sender_create(void);
void         rabin_sender_free(RabinSender* rs);
int          rabin_sender_setup(RabinSender* rs, int bits);
int          rabin_sender_set_secret(RabinSender* rs, uint8_t bit);
int          rabin_sender_round1(RabinSender* rs,
                                  uint8_t** out_N, size_t* N_len);
int          rabin_sender_round2(RabinSender* rs,
                                  const uint8_t* y, size_t y_len,
                                  uint8_t** out_z, size_t* z_len);
int          rabin_sender_round3(RabinSender* rs,
                                  uint8_t** out_enc, size_t* enc_len);

/* Rabin OT receiver */
RabinReceiver* rabin_receiver_create(void);
void           rabin_receiver_free(RabinReceiver* rr);
int            rabin_receiver_round1(RabinReceiver* rr,
                                      const uint8_t* N, size_t N_len);
int            rabin_receiver_round2(RabinReceiver* rr,
                                      uint8_t** out_y, size_t* y_len);
int            rabin_receiver_round3(RabinReceiver* rr,
                                      const uint8_t* z, size_t z_len,
                                      const uint8_t* enc, size_t enc_len);
int            rabin_receiver_get_bit(const RabinReceiver* rr);

/* Complete Rabin OT execution (demo version with small numbers) */
OTResult rabin_ot_execute_full(uint8_t sender_bit, uint8_t* receiver_bit,
                                int* transfer_success);
void     rabin_ot_demo(void);
void     rabin_ot_explain(void);

#endif /* OT_RABIN_H */
