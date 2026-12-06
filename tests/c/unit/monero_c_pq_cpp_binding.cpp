/**
 * Copyright (c) 2026 The Monero Project
 *
 * Redistribution and use in source and binary forms, with or without modification, are
 * permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this list of
 *    conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this list of
 *    conditions and the following disclaimer in the documentation and/or other
 *    materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its contributors may be
 *    used to endorse or promote products derived from this software without specific
 *    prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
 * THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
 * TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "monero_c_pq_cpp_binding.h"

#include <cstring>



namespace monero_pq {

  using the_error = std::runtime_error;

  // the one failure that every rejection of the envelope answers, whatever check fell
  static const char* THE_ENVELOPE_DID_NOT_OPEN = "the envelope did not open";

  key_pair key_pair::generate() {
    key_pair generated;
    if (monero_pq_generate_keypair(&generated.m_struct) != MONERO_OK) {
      throw the_error(monero_last_error() != nullptr ? monero_last_error() : "the key pair did not generate");
    }
    generated.m_x25519_public.assign(generated.m_struct.x25519_public,
        generated.m_struct.x25519_public + generated.m_struct.x25519_public_length);
    generated.m_x25519_private.assign(generated.m_struct.x25519_private,
        generated.m_struct.x25519_private + generated.m_struct.x25519_private_length);
    generated.m_mlkem768_public.assign(generated.m_struct.mlkem768_public,
        generated.m_struct.mlkem768_public + generated.m_struct.mlkem768_public_length);
    generated.m_mlkem768_private.assign(generated.m_struct.mlkem768_private,
        generated.m_struct.mlkem768_private + generated.m_struct.mlkem768_private_length);
    generated.m_owns_the_struct = true;
    return generated;
  }

  key_pair key_pair::from_bytes(const std::vector<uint8_t>& x25519_public,
      const std::vector<uint8_t>& x25519_private, const std::vector<uint8_t>& mlkem768_public,
      const std::vector<uint8_t>& mlkem768_private) {
    key_pair held;
    held.m_x25519_public = x25519_public;
    held.m_x25519_private = x25519_private;
    held.m_mlkem768_public = mlkem768_public;
    held.m_mlkem768_private = mlkem768_private;
    held.m_struct.x25519_public = held.m_x25519_public.data();
    held.m_struct.x25519_public_length = held.m_x25519_public.size();
    held.m_struct.x25519_private = held.m_x25519_private.data();
    held.m_struct.x25519_private_length = held.m_x25519_private.size();
    held.m_struct.mlkem768_public = held.m_mlkem768_public.data();
    held.m_struct.mlkem768_public_length = held.m_mlkem768_public.size();
    held.m_struct.mlkem768_private = held.m_mlkem768_private.data();
    held.m_struct.mlkem768_private_length = held.m_mlkem768_private.size();
    held.m_owns_the_struct = false;
    return held;
  }

  key_pair::~key_pair() {
    if (m_owns_the_struct) {
      monero_pq_free_keypair(&m_struct);
    }
  }

  key_pair::key_pair(key_pair&& other) noexcept
      : m_x25519_public(std::move(other.m_x25519_public)),
        m_x25519_private(std::move(other.m_x25519_private)),
        m_mlkem768_public(std::move(other.m_mlkem768_public)),
        m_mlkem768_private(std::move(other.m_mlkem768_private)),
        m_owns_the_struct(other.m_owns_the_struct) {
    if (m_owns_the_struct) {
      m_struct = other.m_struct;
      other.m_owns_the_struct = false;
      std::memset(&other.m_struct, 0, sizeof(other.m_struct));
    } else {
      // the bytes moved, so the struct's pointers follow them: the moved-into holder points at
      // the buffers it now owns
      m_struct.x25519_public = m_x25519_public.data();
      m_struct.x25519_public_length = m_x25519_public.size();
      m_struct.x25519_private = m_x25519_private.data();
      m_struct.x25519_private_length = m_x25519_private.size();
      m_struct.mlkem768_public = m_mlkem768_public.data();
      m_struct.mlkem768_public_length = m_mlkem768_public.size();
      m_struct.mlkem768_private = m_mlkem768_private.data();
      m_struct.mlkem768_private_length = m_mlkem768_private.size();
    }
  }

  key_pair& key_pair::operator=(key_pair&& other) noexcept {
    if (this != &other) {
      this->~key_pair();
      new (this) key_pair(std::move(other));
    }
    return *this;
  }

  std::vector<uint8_t> encrypt(const std::vector<uint8_t>& plaintext, const key_pair& recipient,
      const std::vector<uint8_t>& aad) {
    uint8_t* envelope = nullptr;
    size_t envelope_length = 0;
    if (monero_pq_encrypt(recipient.m_struct.x25519_public,
          recipient.m_struct.x25519_public_length, recipient.m_struct.mlkem768_public,
          recipient.m_struct.mlkem768_public_length, plaintext.data(), plaintext.size(),
          aad.empty() ? nullptr : aad.data(), aad.size(), &envelope, &envelope_length) != MONERO_OK) {
      throw the_error(monero_last_error() != nullptr ? monero_last_error() : "the envelope did not seal");
    }
    std::vector<uint8_t> sealed(envelope, envelope + envelope_length);
    monero_pq_free_bytes(envelope);
    return sealed;
  }

  std::vector<uint8_t> decrypt(const std::vector<uint8_t>& envelope, const key_pair& recipient,
      const std::vector<uint8_t>& aad) {
    uint8_t* opened = nullptr;
    size_t opened_length = 0;
    if (monero_pq_decrypt(recipient.m_struct.x25519_private,
          recipient.m_struct.x25519_private_length, recipient.m_struct.mlkem768_private,
          recipient.m_struct.mlkem768_private_length, envelope.data(), envelope.size(),
          aad.empty() ? nullptr : aad.data(), aad.size(), &opened, &opened_length) != MONERO_OK) {
      // the failure of the open answers the one message, whatever check fell: the c abi's own
      // message names nothing of it either, but the uniform contract of this binding pins it
      throw the_error(std::string(THE_ENVELOPE_DID_NOT_OPEN));
    }
    std::vector<uint8_t> plaintext(opened, opened + opened_length);
    monero_pq_free_bytes(opened);
    return plaintext;
  }
}
