/**
 * Copyright (c) Libmonero
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#ifndef MONERO_C_PQ_H
#define MONERO_C_PQ_H

#include <stddef.h>
#include <stdint.h>

#include "utils/monero_c_utils.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * A hybrid post-quantum key pair of the envelope: the X25519 half of OpenSSL and the ML-KEM-768
 * half of FIPS 203 that the vendored PQClean implementation computes. The public halves of a key
 * pair seal an envelope; the private halves open it. The X25519 public key is the X.509 encoding
 * that the standard names (44 bytes) and the private key is the PKCS#8 encoding, so the bytes
 * interoperate with every implementation that speaks the encodings, monero-kotlin's included. The
 * ML-KEM-768 public key is the raw 1184-byte encoding of the spec and the private key is the raw
 * 2400-byte expanded form, which is the encoding Bouncy Castle and the jdk use too.
 *
 * Every output buffer is malloc'd by the library and freed by monero_pq_free_bytes(). The key
 * material that the private halves hold is secret: a caller that copies it anywhere wipes the
 * copy when it is done, which the envelope's own zeroization cannot reach.
 */
typedef struct monero_pq_keypair {
  uint8_t* x25519_public;        /**< the X.509 encoding of the X25519 public key, 44 bytes */
  size_t x25519_public_length;
  uint8_t* x25519_private;       /**< the PKCS#8 encoding of the X25519 private key */
  size_t x25519_private_length;
  uint8_t* mlkem768_public;      /**< the raw ML-KEM-768 public key of the spec, 1184 bytes */
  size_t mlkem768_public_length;
  uint8_t* mlkem768_private;     /**< the raw ML-KEM-768 private key of the spec, 2400 bytes */
  size_t mlkem768_private_length;
} monero_pq_keypair;

/**
 * Generates a hybrid key pair. On MONERO_ERROR the struct is zeroed and monero_last_error()
 * answers the message. The struct's buffers are freed together by monero_pq_free_keypair().
 */
MONERO_EXPORT monero_result monero_pq_generate_keypair(monero_pq_keypair* keypair_out);

/**
 * Seals a plaintext to the recipient that the two public halves name, binding the associated data
 * into the authentication. The envelope that returns is the same byte format that monero-kotlin's
 * MoneroPq writes: the version byte, the X.509 encoding of an ephemeral X25519 public key, the
 * ML-KEM-768 ciphertext, the GCM nonce, and the sealed payload, every field behind a four-byte
 * big-endian length. The envelope keeps its confidentiality while either the classical or the
 * post-quantum assumption holds, and falls only when both fall.
 *
 * The aad can be NULL when the caller binds nothing, which is the empty associated data.
 */
MONERO_EXPORT monero_result monero_pq_encrypt(
    const uint8_t* x25519_public, size_t x25519_public_length,
    const uint8_t* mlkem768_public, size_t mlkem768_public_length,
    const uint8_t* plaintext, size_t plaintext_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** envelope_out, size_t* envelope_length_out);

/**
 * Opens an envelope that monero_pq_encrypt or monero-kotlin's MoneroPq sealed, with the
 * recipient's private halves. The failure is uniform: a tampered payload, different associated
 * data, another recipient's key, and a malformed envelope all answer the same error, since the
 * authentication reveals nothing of which check fell.
 */
MONERO_EXPORT monero_result monero_pq_decrypt(
    const uint8_t* x25519_private, size_t x25519_private_length,
    const uint8_t* mlkem768_private, size_t mlkem768_private_length,
    const uint8_t* envelope, size_t envelope_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** plaintext_out, size_t* plaintext_length_out);

/**
 * Frees the buffers of a key pair that monero_pq_generate_keypair filled, wiping the private
 * halves before the release.
 */
MONERO_EXPORT void monero_pq_free_keypair(monero_pq_keypair* keypair);

/**
 * Frees a buffer that monero_pq_encrypt or monero_pq_decrypt returned. The plaintext and the
 * envelope carry no key material, so the free needs no wipe.
 */
MONERO_EXPORT void monero_pq_free_bytes(uint8_t* bytes);

/**
 * A signing pair of the second registry entry: the Ed25519 half for the classical
 * authentication, the ML-DSA-65 half for the post-quantum one. Either half alone carries the
 * authentication through its own transition; the pair holds both. The struct's buffers are
 * freed together by monero_pq_free_signing_keypair(), which wipes the private halves first.
 */
typedef struct monero_pq_signing_keypair {
  uint8_t* ed25519_public; size_t ed25519_public_length;      /**< the X.509 encoding, 44 bytes */
  uint8_t* ed25519_private; size_t ed25519_private_length;    /**< the PKCS#8 encoding, 48 bytes */
  uint8_t* mldsa65_public; size_t mldsa65_public_length;      /**< the ML-DSA-65 public key, 1952 bytes */
  uint8_t* mldsa65_private; size_t mldsa65_private_length;    /**< the ML-DSA-65 private key, 4032 bytes */
} monero_pq_signing_keypair;

/**
 * Generates a signing pair whose halves every implementation of the second entry accepts. On
 * MONERO_ERROR the struct is zeroed and monero_last_error() answers the message.
 */
MONERO_EXPORT monero_result monero_pq_generate_signing_keypair(monero_pq_signing_keypair* keypair_out);

/**
 * Seals the plaintext to the recipient with the sender's signing pair: the first entry's
 * envelope whole, wrapped in the hybrid signature that names who sealed it. The version byte
 * 0x02 names the entry. The Ed25519 and ML-DSA-65 keys are the sender's, in their X.509 and
 * native encodings; a caller who holds the pair from monero_pq_generate_signing_keypair()
 * passes its fields whole.
 */
MONERO_EXPORT monero_result monero_pq_seal_authenticated(
    const uint8_t* x25519_public, size_t x25519_public_length,
    const uint8_t* mlkem768_public, size_t mlkem768_public_length,
    const uint8_t* ed25519_public, size_t ed25519_public_length,
    const uint8_t* mldsa65_public, size_t mldsa65_public_length,
    const uint8_t* ed25519_private, size_t ed25519_private_length,
    const uint8_t* mldsa65_private, size_t mldsa65_private_length,
    const uint8_t* plaintext, size_t plaintext_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** envelope_out, size_t* envelope_length_out);

/**
 * Opens an envelope that monero_pq_seal_authenticated sealed. Every failure answers the uniform
 * rejection: a signature that does not hold, a tampered seal, another recipient's key, and a
 * version this reader does not open are indistinguishable. The sender's public halves are the
 * reader's binding: an envelope that names another sender does not open.
 */
MONERO_EXPORT monero_result monero_pq_open_authenticated(
    const uint8_t* x25519_private, size_t x25519_private_length,
    const uint8_t* mlkem768_private, size_t mlkem768_private_length,
    const uint8_t* ed25519_public, size_t ed25519_public_length,
    const uint8_t* mldsa65_public, size_t mldsa65_public_length,
    const uint8_t* envelope, size_t envelope_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** plaintext_out, size_t* plaintext_length_out);

/**
 * Frees the buffers of a signing pair that monero_pq_generate_signing_keypair filled, wiping
 * the private halves before the release.
 */
MONERO_EXPORT void monero_pq_free_signing_keypair(monero_pq_signing_keypair* keypair);

/**
 * A key pair of the third registry entry: the X25519 half, the ML-KEM-768 half, and the
 * ML-KEM-1024 half. The three-way combiner means the envelope survives any two assumptions
 * falling. The struct's buffers are freed together by monero_pq_free_triple_keypair().
 */
typedef struct monero_pq_triple_keypair {
  uint8_t* x25519_public; size_t x25519_public_length;        /**< the X.509 encoding, 44 bytes */
  uint8_t* x25519_private; size_t x25519_private_length;      /**< the PKCS#8 encoding, 48 bytes */
  uint8_t* mlkem768_public; size_t mlkem768_public_length;    /**< the ML-KEM-768 public key, 1184 bytes */
  uint8_t* mlkem768_private; size_t mlkem768_private_length;  /**< the ML-KEM-768 private key, 2400 bytes */
  uint8_t* mlkem1024_public; size_t mlkem1024_public_length;    /**< the ML-KEM-1024 public key, 1568 bytes */
  uint8_t* mlkem1024_private; size_t mlkem1024_private_length;  /**< the ML-KEM-1024 private key, 3168 bytes */
} monero_pq_triple_keypair;

/**
 * Generates a triple key pair whose halves every implementation of the third entry accepts. On
 * MONERO_ERROR the struct is zeroed and monero_last_error() answers the message.
 */
MONERO_EXPORT monero_result monero_pq_generate_triple_keypair(monero_pq_triple_keypair* keypair_out);

/**
 * Seals the plaintext with the three-way combiner: the ML-KEM-768 ciphertext, the ML-KEM-1024
 * ciphertext, and the ephemeral X25519 public key all in the envelope, the three shared secrets
 * poured into one derivation in the order the format names. The version byte 0x03 names the
 * entry.
 */
MONERO_EXPORT monero_result monero_pq_encrypt_triple(
    const uint8_t* x25519_public, size_t x25519_public_length,
    const uint8_t* mlkem768_public, size_t mlkem768_public_length,
    const uint8_t* mlkem1024_public, size_t mlkem1024_public_length,
    const uint8_t* plaintext, size_t plaintext_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** envelope_out, size_t* envelope_length_out);

/**
 * Opens an envelope that monero_pq_encrypt_triple sealed. Every failure answers the uniform
 * rejection.
 */
MONERO_EXPORT monero_result monero_pq_decrypt_triple(
    const uint8_t* x25519_private, size_t x25519_private_length,
    const uint8_t* mlkem768_private, size_t mlkem768_private_length,
    const uint8_t* mlkem1024_private, size_t mlkem1024_private_length,
    const uint8_t* envelope, size_t envelope_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** plaintext_out, size_t* plaintext_length_out);

/**
 * Frees the buffers of a triple key pair that monero_pq_generate_triple_keypair filled, wiping
 * the private halves before the release.
 */
MONERO_EXPORT void monero_pq_free_triple_keypair(monero_pq_triple_keypair* keypair);

/**
 * Seals the plaintext with the four-way combiner: both lattice ciphertexts, the code-based
 * HQC-128 ciphertext (the vendored liboqs's round-4 shapes, the thirty-two-byte secret), and
 * the ephemeral X25519 public key all in the envelope, the four shared secrets poured into
 * one derivation whose salt names this entry alone. The version byte 0x06 names the entry.
 */
MONERO_EXPORT monero_result monero_pq_encrypt_quad(
    const uint8_t* x25519_public, size_t x25519_public_length,
    const uint8_t* mlkem768_public, size_t mlkem768_public_length,
    const uint8_t* mlkem1024_public, size_t mlkem1024_public_length,
    const uint8_t* hqc_public, size_t hqc_public_length,
    const uint8_t* plaintext, size_t plaintext_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** envelope_out, size_t* envelope_length_out);

/**
 * Opens an envelope that monero_pq_encrypt_quad sealed. Every failure answers the uniform
 * rejection.
 */
MONERO_EXPORT monero_result monero_pq_decrypt_quad(
    const uint8_t* x25519_private, size_t x25519_private_length,
    const uint8_t* mlkem768_private, size_t mlkem768_private_length,
    const uint8_t* mlkem1024_private, size_t mlkem1024_private_length,
    const uint8_t* hqc_private, size_t hqc_private_length,
    const uint8_t* envelope, size_t envelope_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** plaintext_out, size_t* plaintext_length_out);

typedef struct monero_pq_quad_keypair {
  uint8_t* x25519_public; size_t x25519_public_length;        /**< the X.509 encoding, 44 bytes */
  uint8_t* x25519_private; size_t x25519_private_length;      /**< the PKCS#8 encoding, 48 bytes */
  uint8_t* mlkem768_public; size_t mlkem768_public_length;    /**< the ML-KEM-768 public key, 1184 bytes */
  uint8_t* mlkem768_private; size_t mlkem768_private_length;  /**< the ML-KEM-768 private key, 2400 bytes */
  uint8_t* mlkem1024_public; size_t mlkem1024_public_length;  /**< the ML-KEM-1024 public key, 1568 bytes */
  uint8_t* mlkem1024_private; size_t mlkem1024_private_length;/**< the ML-KEM-1024 private key, 3168 bytes */
  uint8_t* hqc_public; size_t hqc_public_length;              /**< the HQC-128 public key, 2241 bytes (the round-4 shapes) */
  uint8_t* hqc_private; size_t hqc_private_length;            /**< the HQC-128 private key, 2321 bytes */
} monero_pq_quad_keypair;

/**
 * Generates a quad key pair whose halves the four-way combiner accepts: the triple's three
 * halves plus the code-based HQC half from the vendored liboqs. On MONERO_ERROR the struct
 * is zeroed and monero_last_error() answers the message.
 */
MONERO_EXPORT monero_result monero_pq_generate_quad_keypair(monero_pq_quad_keypair* keypair_out);

/**
 * Frees the buffers of a quad key pair that monero_pq_generate_quad_keypair filled, wiping
 * the private halves before the release.
 */
MONERO_EXPORT void monero_pq_free_quad_keypair(monero_pq_quad_keypair* keypair);

#ifdef __cplusplus
}
#endif

#endif  // MONERO_C_PQ_H
