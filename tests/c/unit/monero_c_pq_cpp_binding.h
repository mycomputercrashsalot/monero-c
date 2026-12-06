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

#pragma once

#ifndef monero_pq_h
#define monero_pq_h

#include <cstdint>
#include <stdexcept>
#include <vector>

#include "utils/monero_c_pq.h"

/**
 * The hybrid X25519 and ML-KEM-768 envelope over the C ABI of monero-c: one byte format that the
 * kotlin, the c, the rust, and the python implementations of the conformance program hold, so
 * that an envelope sealed by any one of them opens under the others.
 *
 * The seal binds the associated data the caller names, and the failure of any rejection answers
 * one exception whatever check fell, since a reader that answers differently for different
 * failures is an oracle for the one who crafts the envelopes.
 */
namespace monero_pq {

  /**
   * A hybrid key pair: the X25519 halves in their DER wrappings and the ML-KEM-768 halves in
   * their native encodings, whose buffers the C ABI owns and the destructor releases with the
   * private halves wiped before the free.
   */
  class key_pair {
  public:

    /**
     * Generates a key pair whose halves every implementation of the format accepts.
     *
     * @return the generated key pair
     * @throws std::runtime_error if the generation failed
     */
    static key_pair generate();

    /**
     * Holds the key pair from the bytes of a fixture, whose buffers this holder owns. The
     * destructor never releases them through the C ABI, since the bytes are the caller's own.
     *
     * @param x25519_public the X25519 public key, forty-four bytes of SPKI
     * @param x25519_private the X25519 private key, forty-eight bytes of PKCS#8
     * @param mlkem768_public the ML-KEM-768 public key, eleven hundred and eighty-four bytes
     * @param mlkem768_private the ML-KEM-768 private key, twenty-four hundred bytes
     * @return the key pair holding the bytes
     */
    static key_pair from_bytes(const std::vector<uint8_t>& x25519_public,
        const std::vector<uint8_t>& x25519_private, const std::vector<uint8_t>& mlkem768_public,
        const std::vector<uint8_t>& mlkem768_private);

    /**
     * Releases the buffers of a generated key pair, wiping the private halves first. A key pair
     * built from the caller's bytes never goes through the release, since those buffers are the
     * caller's own.
     */
    ~key_pair();

    key_pair(const key_pair&) = delete;
    key_pair& operator=(const key_pair&) = delete;

    key_pair(key_pair&& other) noexcept;
    key_pair& operator=(key_pair&& other) noexcept;

    /** @return the X25519 public key, forty-four bytes of SPKI */
    const std::vector<uint8_t>& get_x25519_public() const { return m_x25519_public; }

    /** @return the X25519 private key, forty-eight bytes of PKCS#8 */
    const std::vector<uint8_t>& get_x25519_private() const { return m_x25519_private; }

    /** @return the ML-KEM-768 public key */
    const std::vector<uint8_t>& get_mlkem768_public() const { return m_mlkem768_public; }

    /** @return the ML-KEM-768 private key */
    const std::vector<uint8_t>& get_mlkem768_private() const { return m_mlkem768_private; }

  private:

    friend std::vector<uint8_t> encrypt(const std::vector<uint8_t>& plaintext,
        const key_pair& recipient, const std::vector<uint8_t>& aad);
    friend std::vector<uint8_t> decrypt(const std::vector<uint8_t>& envelope,
        const key_pair& recipient, const std::vector<uint8_t>& aad);

    key_pair() = default;

    std::vector<uint8_t> m_x25519_public;
    std::vector<uint8_t> m_x25519_private;
    std::vector<uint8_t> m_mlkem768_public;
    std::vector<uint8_t> m_mlkem768_private;
    monero_pq_keypair m_struct{};
    bool m_owns_the_struct = false;
  };

  /**
   * Seals the plaintext to the recipient, binding the associated data into the authentication.
   *
   * @param plaintext the bytes to seal
   * @param recipient the key pair whose public halves name the recipient
   * @param aad the associated data the seal binds, empty when the caller binds nothing
   * @return the envelope, the byte format every implementation of the scheme holds
   * @throws std::runtime_error if the seal failed
   */
  std::vector<uint8_t> encrypt(const std::vector<uint8_t>& plaintext, const key_pair& recipient,
      const std::vector<uint8_t>& aad = {});

  /**
   * Opens an envelope that encrypt sealed, with the recipient's hybrid private key.
   *
   * @param envelope the envelope to open
   * @param recipient the key pair whose private halves answer
   * @param aad the associated data the seal bound
   * @return the payload the envelope carried
   * @throws std::runtime_error if the envelope did not open: a tampered payload, different
   *         associated data, another recipient's key, a malformed length, and a version this
   *         reader does not open are indistinguishable
   */
  std::vector<uint8_t> decrypt(const std::vector<uint8_t>& envelope, const key_pair& recipient,
      const std::vector<uint8_t>& aad = {});
}

#endif /* monero_pq_h */
