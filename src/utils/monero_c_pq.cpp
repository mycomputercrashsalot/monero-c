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

#include "utils/monero_c_pq.h"

#include <cstring>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

#ifdef MONERO_C_BUILD
#include "common/monero_c_common.h"
#else
// the standalone build (the conformance program's c/ tree compiles this file without the
// full monero-c build's MONERO_C_BUILD definition): the same boundary helpers the common
// header provides, with the pq-local state they serve. the messages, the codes, and the
// reset discipline match the full library's semantics, and monero_last_error() and
// monero_last_error_code() answer this state where the full build's utils answer the
// shared one. the slow-hash scratchpad release the full guard runs is a monero-crypto
// concern this module never triggers
#include <exception>
#include <ios>
#include <new>
#include <system_error>

namespace {
namespace monero_c {

thread_local std::string g_last_error;
thread_local monero_error_code g_last_error_code = MONERO_ERROR_NONE;

void set_last_error(const char* msg, monero_error_code code = MONERO_ERROR_GENERIC) noexcept {
  g_last_error_code = code;
  try { g_last_error = msg; } catch (...) { g_last_error.clear(); }
}

void set_null_error(const char* name) noexcept {
  g_last_error_code = MONERO_ERROR_INVALID_ARGUMENT;
  try { g_last_error = std::string(name) + " must not be null"; } catch (...) { g_last_error.clear(); }
}

void set_last_error_from_current_exception() noexcept {
  try {
    throw;
  } catch (const std::bad_alloc& e) {
    set_last_error(e.what(), MONERO_ERROR_OUT_OF_MEMORY);
  } catch (const std::invalid_argument& e) {
    set_last_error(e.what(), MONERO_ERROR_INVALID_ARGUMENT);
  } catch (const std::ios_base::failure& e) {
    set_last_error(e.what(), MONERO_ERROR_IO);
  } catch (const std::system_error& e) {
    set_last_error(e.what(), MONERO_ERROR_IO);
  } catch (const std::exception& e) {
    set_last_error(e.what(), MONERO_ERROR_GENERIC);
  } catch (...) {
    set_last_error("unknown error", MONERO_ERROR_GENERIC);
  }
}

template <class T>
void reset_out(T* out) {
  if (out != nullptr) *out = T();
}

inline bool require(const void* ptr, const char* name) {
  if (ptr != nullptr) return true;
  set_null_error(name);
  return false;
}

template <class F>
monero_result guard(F&& fn) {
  try {
    fn();
    return MONERO_OK;
  } catch (...) {
    set_last_error_from_current_exception();
    return MONERO_ERROR;
  }
}

}  // namespace monero_c
}  // namespace

MONERO_EXPORT const char* monero_last_error(void) { return monero_c::g_last_error.c_str(); }
MONERO_EXPORT monero_error_code monero_last_error_code(void) { return monero_c::g_last_error_code; }
#endif

// the vendored C of PQClean carries C linkage, which the header does not name itself
extern "C" {
#include "pqclean/ml-dsa-65/sign.h"
#include "pqclean/ml-kem-1024/kem.h"
#include "pqclean/ml-kem-768/kem.h"

// the hqc leg of the four-way combiner: the vendored liboqs static (0.16.0, the round-4
// shapes -- the thirty-two-byte shared secret, the HQC-1 algorithm name)
#ifndef MONERO_C_PQ_NO_HQC
#include <oqs/kem.h>
#endif
}

namespace {

// the constants of the envelope format, which monero-kotlin's MoneroPq shares byte for byte
constexpr uint8_t ENVELOPE_VERSION = 1;
const char DERIVATION_SALT[] = "MoneroPq-Hybrid-Envelope-v1";
constexpr size_t NONCE_LENGTH = 12;
constexpr size_t SESSION_KEY_LENGTH = 32;
constexpr size_t GCM_TAG_LENGTH = 16;
constexpr size_t MLKEM768_PUBLIC_LENGTH = PQCLEAN_MLKEM768_CLEAN_CRYPTO_PUBLICKEYBYTES;
constexpr size_t MLKEM768_PRIVATE_LENGTH = PQCLEAN_MLKEM768_CLEAN_CRYPTO_SECRETKEYBYTES;
constexpr size_t MLKEM768_CIPHERTEXT_LENGTH = PQCLEAN_MLKEM768_CLEAN_CRYPTO_CIPHERTEXTBYTES;
constexpr size_t MLKEM768_SECRET_LENGTH = PQCLEAN_MLKEM768_CLEAN_CRYPTO_BYTES;

// the uniform failure of the seal: every rejection answers the same message, since the
// authentication reveals nothing of which check fell
[[noreturn]] void fail_uniform() {
  throw std::runtime_error("the envelope did not open");
}

// frees an OpenSSL type with its own function, which the unique_ptr below carries
template <class T, void (*F)(T*)>
struct openssl_deleter {
  void operator()(T* ptr) const { F(ptr); }
};
using evp_pkey_ctx = std::unique_ptr<EVP_PKEY_CTX, openssl_deleter<EVP_PKEY_CTX, EVP_PKEY_CTX_free>>;
using evp_pkey = std::unique_ptr<EVP_PKEY, openssl_deleter<EVP_PKEY, EVP_PKEY_free>>;
using evp_cipher_ctx = std::unique_ptr<EVP_CIPHER_CTX, openssl_deleter<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free>>;

// releases a buffer that an i2d_ function of openssl allocated, cleansing it first when it
// holds private material: the macro OPENSSL_free cannot do either for a deleter
void openssl_free(uint8_t* bytes) {
  OPENSSL_free(bytes);
}
using x509_bytes = std::unique_ptr<uint8_t, openssl_deleter<uint8_t, openssl_free>>;

// the PKCS#8 info of a key, released with its own free
void free_pkey_info(PKCS8_PRIV_KEY_INFO* info) {
  PKCS8_PRIV_KEY_INFO_free(info);
}
using pkey_info = std::unique_ptr<PKCS8_PRIV_KEY_INFO, openssl_deleter<PKCS8_PRIV_KEY_INFO, free_pkey_info>>;

// wipes the bytes of a secret, which the compiler cannot fold away
void wipe(uint8_t* bytes, size_t length) {
  OPENSSL_cleanse(bytes, length);
}

// the associated data of a call: null with a positive length names no bytes, and the seal would
// read from the null pointer, so the entry points answer the null-argument error before it
bool aad_is_well_formed(const uint8_t* aad, size_t length) {
  return aad != nullptr || length == 0;
}

// the lengths that the int casts of the openssl interfaces hold: a caller who names more than
// two gibibytes of anything holds a buffer the interfaces cannot address, and the cast would
// wrap it to a small answer, which the entry points refuse before the wrap
bool length_fits_the_int(size_t length) {
  return length <= static_cast<size_t>(INT32_MAX);
}

// a buffer that openssl allocated and that holds private material: it is cleansed and released
// on every path that leaves the frame
class secret_bytes {
public:
  secret_bytes(uint8_t* bytes, size_t length) : bytes_(bytes), length_(length) {}
  ~secret_bytes() {
    if (bytes_ != nullptr) {
      wipe(bytes_, length_);
      OPENSSL_free(bytes_);
    }
  }
  secret_bytes(const secret_bytes&) = delete;
  secret_bytes& operator=(const secret_bytes&) = delete;
  const uint8_t* get() const { return bytes_; }
  size_t size() const { return length_; }
private:
  uint8_t* bytes_;
  size_t length_;
};

// the secrets of the derivation never outlive their frame, whatever path leaves it: the guard
// cleanses on the return and on the unwind alike, which a plain wipe at the end of the body
// cannot promise, since the uniform failure of a crafted envelope throws past it
class wiped_buffer {
public:
  explicit wiped_buffer(std::vector<uint8_t> bytes) : bytes_(std::move(bytes)) {}
  ~wiped_buffer() { wipe(bytes_.data(), bytes_.size()); }
  wiped_buffer(const wiped_buffer&) = delete;
  wiped_buffer& operator=(const wiped_buffer&) = delete;
  const uint8_t* data() const { return bytes_.data(); }
  size_t size() const { return bytes_.size(); }
private:
  std::vector<uint8_t> bytes_;
};

// the buffers that the abi returns are malloc'd, which monero_pq_free_bytes releases
uint8_t* dup_bytes(const uint8_t* data, size_t length) {
  // an empty field answers a valid pointer too, since malloc of zero may lawfully return null
  uint8_t* out = static_cast<uint8_t*>(malloc(length == 0 ? 1 : length));
  if (out == nullptr) throw std::bad_alloc();
  if (length > 0) memcpy(out, data, length);
  return out;
}

// the serialization of the envelope: every field behind a four-byte big-endian length, which the
// kotlin's MoneroPq writes identically
void append_field(std::vector<uint8_t>& out, const uint8_t* data, size_t length) {
  out.push_back(static_cast<uint8_t>((length >> 24) & 0xff));
  out.push_back(static_cast<uint8_t>((length >> 16) & 0xff));
  out.push_back(static_cast<uint8_t>((length >> 8) & 0xff));
  out.push_back(static_cast<uint8_t>(length & 0xff));
  out.insert(out.end(), data, data + length);
}

// reads the field that append_field wrote, throwing the uniform failure when the envelope ends
// inside it or carries a length that runs past its end
std::vector<uint8_t> parse_field(const uint8_t*& cursor, const uint8_t* end) {
  if (end - cursor < 4) fail_uniform();
  size_t length = (static_cast<size_t>(cursor[0]) << 24) | (static_cast<size_t>(cursor[1]) << 16) |
                  (static_cast<size_t>(cursor[2]) << 8) | static_cast<size_t>(cursor[3]);
  cursor += 4;
  if (length > static_cast<size_t>(end - cursor)) fail_uniform();
  std::vector<uint8_t> field(cursor, cursor + length);
  cursor += length;
  return field;
}

// generates an X25519 key pair and answers it as the openssl pkey, which the caller exports
evp_pkey generate_x25519() {
  evp_pkey_ctx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
  if (ctx == nullptr) throw std::runtime_error("the x25519 context did not open");
  if (EVP_PKEY_keygen_init(ctx.get()) <= 0) throw std::runtime_error("the x25519 keygen did not start");
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_keygen(ctx.get(), &raw) <= 0) throw std::runtime_error("the x25519 keygen failed");
  return evp_pkey(raw);
}

// reads the X.509 encoding of an X25519 public key
evp_pkey read_x25519_public(const uint8_t* encoded, size_t length) {
  const uint8_t* cursor = encoded;
  EVP_PKEY* raw = d2i_PUBKEY(nullptr, &cursor, static_cast<long>(length));
  if (raw == nullptr) fail_uniform();
  evp_pkey wrapped(raw);
  if (cursor != encoded + length) fail_uniform();
  return wrapped;
}

// reads the PKCS#8 encoding of an X25519 private key
evp_pkey read_x25519_private(const uint8_t* encoded, size_t length) {
  const uint8_t* cursor = encoded;
  pkey_info info(d2i_PKCS8_PRIV_KEY_INFO(nullptr, &cursor, static_cast<long>(length)));
  if (info == nullptr) fail_uniform();
  EVP_PKEY* raw = EVP_PKCS82PKEY(info.get());
  if (raw == nullptr) fail_uniform();
  return evp_pkey(raw);
}

// the x25519 agreement of the two halves, whose secret the caller wipes
std::vector<uint8_t> x25519_agree(EVP_PKEY* private_key, EVP_PKEY* public_key) {
  evp_pkey_ctx ctx(EVP_PKEY_CTX_new(private_key, nullptr));
  if (ctx == nullptr) fail_uniform();
  if (EVP_PKEY_derive_init(ctx.get()) <= 0) fail_uniform();
  if (EVP_PKEY_derive_set_peer(ctx.get(), public_key) <= 0) fail_uniform();
  size_t length = 0;
  if (EVP_PKEY_derive(ctx.get(), nullptr, &length) <= 0) fail_uniform();
  std::vector<uint8_t> secret(length);
  if (EVP_PKEY_derive(ctx.get(), secret.data(), &length) <= 0) fail_uniform();
  secret.resize(length);
  return secret;
}

// the hybrid derivation: both secrets poured into one HKDF-SHA256 under the salt that names this
// envelope format, which survives the fall of either assumption
std::vector<uint8_t> derive_session_key(const uint8_t* pq_secret, size_t pq_length,
                                        const uint8_t* classical_secret, size_t classical_length,
                                        const uint8_t* aad, size_t aad_length) {
  wiped_buffer both{[&] {
    std::vector<uint8_t> concatenation(pq_length + classical_length);
    memcpy(concatenation.data(), pq_secret, pq_length);
    memcpy(concatenation.data() + pq_length, classical_secret, classical_length);
    return concatenation;
  }()};

  evp_pkey_ctx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
  if (ctx == nullptr) throw std::runtime_error("the derivation did not open");
  if (EVP_PKEY_derive_init(ctx.get()) <= 0) throw std::runtime_error("the derivation did not start");
  if (EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) <= 0) throw std::runtime_error("the derivation rejected its digest");
  if (EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), reinterpret_cast<const unsigned char*>(DERIVATION_SALT),
                                   static_cast<int>(strlen(DERIVATION_SALT))) <= 0)
    throw std::runtime_error("the derivation rejected its salt");
  if (EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), const_cast<uint8_t*>(both.data()), static_cast<int>(both.size())) <= 0)
    throw std::runtime_error("the derivation rejected its secrets");
  if (aad_length > 0 && EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), aad, static_cast<int>(aad_length)) <= 0)
    throw std::runtime_error("the derivation rejected its info");

  std::vector<uint8_t> session_key(SESSION_KEY_LENGTH);
  size_t length = SESSION_KEY_LENGTH;
  if (EVP_PKEY_derive(ctx.get(), session_key.data(), &length) <= 0) throw std::runtime_error("the derivation failed");
  return session_key;
}

}  // namespace

extern "C" {

MONERO_EXPORT monero_result monero_pq_generate_keypair(monero_pq_keypair* keypair_out) {
  if (keypair_out == nullptr) {
    monero_c::set_null_error("keypair_out");
    return MONERO_ERROR;
  }
  memset(keypair_out, 0, sizeof(*keypair_out));
  return monero_c::guard([&] {
    // the classical half: the X25519 key pair, exported through the standard encodings
    evp_pkey x25519 = generate_x25519();

    uint8_t* public_encoded = nullptr;
    int public_length = i2d_PUBKEY(x25519.get(), &public_encoded);
    if (public_length <= 0) throw std::runtime_error("the x25519 public key did not encode");
    x509_bytes public_bytes(public_encoded);

    pkey_info info(EVP_PKEY2PKCS8(x25519.get()));
    if (info == nullptr) throw std::runtime_error("the x25519 private key did not convert");
    uint8_t* private_encoded = nullptr;
    int private_length = i2d_PKCS8_PRIV_KEY_INFO(info.get(), &private_encoded);
    if (private_length <= 0) throw std::runtime_error("the x25519 private key did not encode");
    // the encoded private key is secret: it is cleansed and released on every path, the failures
    // included, which the holder below owns alone
    secret_bytes private_bytes(private_encoded, static_cast<size_t>(private_length));

    // the post-quantum half: the ML-KEM-768 key pair of the vendored PQClean implementation
    std::vector<uint8_t> mlkem_public(MLKEM768_PUBLIC_LENGTH);
    wiped_buffer mlkem_private{std::vector<uint8_t>(MLKEM768_PRIVATE_LENGTH)};
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(mlkem_public.data(), const_cast<uint8_t*>(mlkem_private.data())) != 0)
      throw std::runtime_error("the ML-KEM-768 keygen failed");

    // the halves are built one by one, and a failure of a later allocation releases and wipes
    // the ones that answered, so the contract of the header holds: the caller's struct stays
    // empty and nothing the frame built survives the throw
    monero_pq_keypair built{};
    try {
      built.x25519_public = dup_bytes(public_bytes.get(), static_cast<size_t>(public_length));
      built.x25519_public_length = static_cast<size_t>(public_length);
      built.x25519_private = dup_bytes(private_bytes.get(), private_bytes.size());
      built.x25519_private_length = private_bytes.size();
      built.mlkem768_public = dup_bytes(mlkem_public.data(), mlkem_public.size());
      built.mlkem768_public_length = mlkem_public.size();
      built.mlkem768_private = dup_bytes(mlkem_private.data(), mlkem_private.size());
      built.mlkem768_private_length = mlkem_private.size();
    } catch (...) {
      free(built.x25519_public);
      if (built.x25519_private != nullptr) wipe(built.x25519_private, built.x25519_private_length);
      free(built.x25519_private);
      free(built.mlkem768_public);
      if (built.mlkem768_private != nullptr) wipe(built.mlkem768_private, built.mlkem768_private_length);
      free(built.mlkem768_private);
      throw;
    }
    *keypair_out = built;
  });
}

static monero_result encrypt_internal(const uint8_t* x25519_public, size_t x25519_public_length,
                                const uint8_t* mlkem768_public, size_t mlkem768_public_length,
                                const uint8_t* plaintext, size_t plaintext_length,
                                const uint8_t* aad, size_t aad_length,
                                uint8_t** envelope_out, size_t* out_envelope_length,
                                const uint8_t* derivation_context, size_t derivation_context_length) {
  monero_c::reset_out(envelope_out);
  monero_c::reset_out(out_envelope_length);
  if (!monero_c::require(x25519_public, "x25519_public")) return MONERO_ERROR;
  if (!monero_c::require(mlkem768_public, "mlkem768_public")) return MONERO_ERROR;
  if (!monero_c::require(plaintext, "plaintext") && plaintext_length > 0) return MONERO_ERROR;
  if (!aad_is_well_formed(aad, aad_length)) {
    monero_c::set_null_error("aad");
    return MONERO_ERROR;
  }
  if (!length_fits_the_int(aad_length) || !length_fits_the_int(plaintext_length)) {
    monero_c::set_last_error("the lengths of the seal do not fit the two gibibytes the interfaces address");
    return MONERO_ERROR;
  }
  if (!monero_c::require(envelope_out, "envelope_out")) return MONERO_ERROR;
  if (!monero_c::require(out_envelope_length, "out_envelope_length")) return MONERO_ERROR;
  return monero_c::guard([&] {
    if (mlkem768_public_length != MLKEM768_PUBLIC_LENGTH)
      throw std::invalid_argument("the ML-KEM-768 public key is not the 1184 bytes the spec names");

    // the post-quantum half: the encapsulation to the recipient's ML-KEM-768 public key, whose
    // secret the guard wipes on every path that leaves the frame
    std::vector<uint8_t> pq_ciphertext(MLKEM768_CIPHERTEXT_LENGTH);
    wiped_buffer pq_secret{std::vector<uint8_t>(MLKEM768_SECRET_LENGTH)};
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(pq_ciphertext.data(), const_cast<uint8_t*>(pq_secret.data()), mlkem768_public) != 0)
      fail_uniform();

    // the classical half: an ephemeral X25519 whose public key the envelope carries
    evp_pkey ephemeral = generate_x25519();
    evp_pkey recipient_public = read_x25519_public(x25519_public, x25519_public_length);
    wiped_buffer classical_secret{x25519_agree(ephemeral.get(), recipient_public.get())};

    uint8_t* ephemeral_encoded = nullptr;
    int ephemeral_length = i2d_PUBKEY(ephemeral.get(), &ephemeral_encoded);
    if (ephemeral_length <= 0) fail_uniform();
    x509_bytes ephemeral_bytes(ephemeral_encoded);

    // the hybrid derivation: both secrets poured into one HKDF, whose answer the guard wipes
    // too. the info carries the shape's context ahead of the caller's associated data when a
    // shape builds on this core with its own domain
    std::vector<uint8_t> derivation_info;
    const uint8_t* info_bytes = aad;
    size_t info_length = aad_length;
    if (derivation_context_length > 0) {
      derivation_info.reserve(derivation_context_length + aad_length);
      derivation_info.insert(derivation_info.end(), derivation_context, derivation_context + derivation_context_length);
      derivation_info.insert(derivation_info.end(), aad, aad + aad_length);
      info_bytes = derivation_info.data();
      info_length = derivation_info.size();
    }
    wiped_buffer session_key{derive_session_key(pq_secret.data(), pq_secret.size(),
                                                classical_secret.data(), classical_secret.size(),
                                                info_bytes, info_length)};

    // the seal: AES-256-GCM over the payload, the associated data, and the envelope's public parts
    uint8_t nonce[NONCE_LENGTH];
    if (RAND_bytes(nonce, static_cast<int>(NONCE_LENGTH)) != 1) throw std::runtime_error("the nonce did not generate");

    std::vector<uint8_t> sealed;
    {
      evp_cipher_ctx ctx(EVP_CIPHER_CTX_new());
      if (ctx == nullptr) throw std::runtime_error("the seal did not open");
      if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) <= 0) fail_uniform();
      if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(NONCE_LENGTH), nullptr) <= 0) fail_uniform();
      if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, session_key.data(), nonce) <= 0) fail_uniform();

      // the version byte joins the authentication: the registry binds its own selector
      // into every core envelope's tag
      int moved = 0;
      const uint8_t version_byte_v1 = ENVELOPE_VERSION;
      if (EVP_EncryptUpdate(ctx.get(), nullptr, &moved, &version_byte_v1, 1) <= 0) fail_uniform();
      if (aad_length > 0 && EVP_EncryptUpdate(ctx.get(), nullptr, &moved, aad, static_cast<int>(aad_length)) <= 0) fail_uniform();
      if (EVP_EncryptUpdate(ctx.get(), nullptr, &moved, ephemeral_bytes.get(), ephemeral_length) <= 0) fail_uniform();
      if (EVP_EncryptUpdate(ctx.get(), nullptr, &moved, pq_ciphertext.data(), static_cast<int>(pq_ciphertext.size())) <= 0)
        fail_uniform();

      sealed.resize(plaintext_length + GCM_TAG_LENGTH);
      int sealed_length = 0;
      if (plaintext_length > 0 &&
          EVP_EncryptUpdate(ctx.get(), sealed.data(), &sealed_length, plaintext, static_cast<int>(plaintext_length)) <= 0)
        fail_uniform();
      int final_length = 0;
      if (EVP_EncryptFinal_ex(ctx.get(), sealed.data() + sealed_length, &final_length) <= 0) fail_uniform();
      sealed_length += final_length;
      if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, static_cast<int>(GCM_TAG_LENGTH),
                              sealed.data() + sealed_length) <= 0)
        fail_uniform();
      sealed.resize(static_cast<size_t>(sealed_length) + GCM_TAG_LENGTH);
    }

    // the envelope: version, the ephemeral public key, the ML-KEM ciphertext, the nonce, the seal
    std::vector<uint8_t> envelope;
    envelope.reserve(1 + 4 + static_cast<size_t>(ephemeral_length) + 4 + pq_ciphertext.size() + 4 + NONCE_LENGTH +
                     4 + sealed.size());
    envelope.push_back(ENVELOPE_VERSION);
    append_field(envelope, ephemeral_bytes.get(), static_cast<size_t>(ephemeral_length));
    append_field(envelope, pq_ciphertext.data(), pq_ciphertext.size());
    append_field(envelope, nonce, NONCE_LENGTH);
    append_field(envelope, sealed.data(), sealed.size());

    *envelope_out = dup_bytes(envelope.data(), envelope.size());
    *out_envelope_length = envelope.size();
  });
}

static monero_result decrypt_internal(const uint8_t* x25519_private, size_t x25519_private_length,
                                const uint8_t* mlkem768_private, size_t mlkem768_private_length,
                                const uint8_t* envelope, size_t envelope_length,
                                const uint8_t* aad, size_t aad_length,
                                uint8_t** plaintext_out, size_t* out_plaintext_length,
                                const uint8_t* derivation_context, size_t derivation_context_length) {
  monero_c::reset_out(plaintext_out);
  monero_c::reset_out(out_plaintext_length);
  if (!monero_c::require(x25519_private, "x25519_private")) return MONERO_ERROR;
  if (!monero_c::require(mlkem768_private, "mlkem768_private")) return MONERO_ERROR;
  if (!monero_c::require(envelope, "envelope")) return MONERO_ERROR;
  if (!aad_is_well_formed(aad, aad_length)) {
    monero_c::set_null_error("aad");
    return MONERO_ERROR;
  }
  if (!length_fits_the_int(aad_length) || !length_fits_the_int(envelope_length)) {
    monero_c::set_last_error("the lengths of the open do not fit the two gibibytes the interfaces address");
    return MONERO_ERROR;
  }
  if (!monero_c::require(plaintext_out, "plaintext_out")) return MONERO_ERROR;
  if (!monero_c::require(out_plaintext_length, "out_plaintext_length")) return MONERO_ERROR;
  return monero_c::guard([&] {
    if (mlkem768_private_length != MLKEM768_PRIVATE_LENGTH)
      throw std::invalid_argument("the ML-KEM-768 private key is not the 2400 bytes the spec names");
    if (envelope_length < 1 || envelope[0] != ENVELOPE_VERSION) fail_uniform();

    // the envelope's fields, in the order the format names, whose lengths the format fixes: the
    // decapsulation reads the full 1088 bytes of the ciphertext and the seal the full 12 of the
    // nonce whatever the field says, so a field of another length answers the uniform failure
    // before any read
    const uint8_t* cursor = envelope + 1;
    const uint8_t* end = envelope + envelope_length;
    std::vector<uint8_t> ephemeral_public_bytes = parse_field(cursor, end);
    std::vector<uint8_t> pq_ciphertext = parse_field(cursor, end);
    std::vector<uint8_t> nonce = parse_field(cursor, end);
    std::vector<uint8_t> sealed = parse_field(cursor, end);
    if (cursor != end) fail_uniform();
    if (pq_ciphertext.size() != MLKEM768_CIPHERTEXT_LENGTH) fail_uniform();
    if (nonce.size() != NONCE_LENGTH) fail_uniform();
    if (sealed.size() < GCM_TAG_LENGTH) fail_uniform();

    // the post-quantum half: the decapsulation with the recipient's ML-KEM-768 private key,
    // whose secret the guard wipes on every path, the tag failure included
    wiped_buffer pq_secret{std::vector<uint8_t>(MLKEM768_SECRET_LENGTH)};
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(const_cast<uint8_t*>(pq_secret.data()), pq_ciphertext.data(), mlkem768_private) != 0)
      fail_uniform();

    // the classical half: the agreement between the recipient's private key and the ephemeral
    evp_pkey recipient_private = read_x25519_private(x25519_private, x25519_private_length);
    evp_pkey ephemeral_public = read_x25519_public(ephemeral_public_bytes.data(), ephemeral_public_bytes.size());
    wiped_buffer classical_secret{x25519_agree(recipient_private.get(), ephemeral_public.get())};

    // the same derivation, the same seal, the shape's context ahead of the caller's data
    std::vector<uint8_t> derivation_info;
    const uint8_t* info_bytes = aad;
    size_t info_length = aad_length;
    if (derivation_context_length > 0) {
      derivation_info.reserve(derivation_context_length + aad_length);
      derivation_info.insert(derivation_info.end(), derivation_context, derivation_context + derivation_context_length);
      derivation_info.insert(derivation_info.end(), aad, aad + aad_length);
      info_bytes = derivation_info.data();
      info_length = derivation_info.size();
    }
    wiped_buffer session_key{derive_session_key(pq_secret.data(), pq_secret.size(),
                                                classical_secret.data(), classical_secret.size(),
                                                info_bytes, info_length)};

    std::vector<uint8_t> plaintext(sealed.size() - GCM_TAG_LENGTH);
    {
      evp_cipher_ctx ctx(EVP_CIPHER_CTX_new());
      if (ctx == nullptr) throw std::runtime_error("the seal did not open");
      if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) <= 0) fail_uniform();
      if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(NONCE_LENGTH), nullptr) <= 0) fail_uniform();
      if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, session_key.data(), nonce.data()) <= 0) fail_uniform();

      int moved = 0;
      const uint8_t version_byte_v1 = ENVELOPE_VERSION;
      if (EVP_DecryptUpdate(ctx.get(), nullptr, &moved, &version_byte_v1, 1) <= 0) fail_uniform();
      if (aad_length > 0 && EVP_DecryptUpdate(ctx.get(), nullptr, &moved, aad, static_cast<int>(aad_length)) <= 0) fail_uniform();
      if (EVP_DecryptUpdate(ctx.get(), nullptr, &moved, ephemeral_public_bytes.data(),
                            static_cast<int>(ephemeral_public_bytes.size())) <= 0)
        fail_uniform();
      if (EVP_DecryptUpdate(ctx.get(), nullptr, &moved, pq_ciphertext.data(), static_cast<int>(pq_ciphertext.size())) <= 0)
        fail_uniform();

      int plaintext_length = 0;
      if (!plaintext.empty() &&
          EVP_DecryptUpdate(ctx.get(), plaintext.data(), &plaintext_length, sealed.data(),
                            static_cast<int>(sealed.size() - GCM_TAG_LENGTH)) <= 0)
        fail_uniform();
      if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, static_cast<int>(GCM_TAG_LENGTH),
                              const_cast<uint8_t*>(sealed.data() + sealed.size() - GCM_TAG_LENGTH)) <= 0)
        fail_uniform();
      int final_length = 0;
      if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + plaintext_length, &final_length) <= 0) fail_uniform();
      plaintext_length += final_length;
      if (plaintext_length < 0 || static_cast<size_t>(plaintext_length) != plaintext.size()) fail_uniform();
    }

    *plaintext_out = dup_bytes(plaintext.data(), plaintext.size());
    *out_plaintext_length = plaintext.size();
  });
}

MONERO_EXPORT void monero_pq_free_keypair(monero_pq_keypair* keypair) {
  if (keypair == nullptr) return;
  // the private halves are wiped before the release
  if (keypair->mlkem768_private != nullptr) wipe(keypair->mlkem768_private, keypair->mlkem768_private_length);
  if (keypair->x25519_private != nullptr) wipe(keypair->x25519_private, keypair->x25519_private_length);
  free(keypair->x25519_public);
  free(keypair->x25519_private);
  free(keypair->mlkem768_public);
  free(keypair->mlkem768_private);
  memset(keypair, 0, sizeof(*keypair));
}

MONERO_EXPORT void monero_pq_free_bytes(uint8_t* bytes) {
  free(bytes);
}


// ---------------------------------------------------------------------------------------------
// the second and third registry entries: the authenticated envelope and the three-way combiner
// ---------------------------------------------------------------------------------------------

// the fixed prefixes of the Ed25519 wrappings, which the format carries the way it carries the
// X25519 half: the public key as its X.509 encoding, the private as its PKCS#8
const uint8_t ED25519_SPKI_PREFIX[] = {0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00};
const uint8_t ED25519_PKCS8_PREFIX[] = {0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20};

// the Ed25519 sizes the second entry's format fixes
const size_t ED25519_PUBLIC_LENGTH = 44;
const size_t ED25519_PRIVATE_LENGTH = 48;
const size_t ED25519_SIGNATURE_LENGTH = 64;
const size_t MLDSA65_PUBLIC_LENGTH = 1952;
const size_t MLDSA65_PRIVATE_LENGTH = 4032;
const size_t MLDSA65_SIGNATURE_LENGTH = 3309;
// the ML-KEM-1024 sizes as the FIPS 203 spec names them, not as the vendored headers' shared
// KYBER_* macros resolve: both parameter sets' headers define the same unqualified names, and
// whichever the preprocessor met last would win, so the third entry pins its own numbers
const size_t MLKEM1024_PUBLIC_LENGTH = 1568;
const size_t MLKEM1024_PRIVATE_LENGTH = 3168;
const size_t MLKEM1024_CIPHERTEXT_LENGTH = 1568;
const size_t X25519_PUBLIC_LENGTH = 44;
const uint8_t AUTHENTICATED_VERSION = 0x02;
const uint8_t TRIPLE_VERSION = 0x03;

const uint8_t QUAD_VERSION = 0x06;
const size_t HQC_PUBLIC_LENGTH = 2241;
const size_t HQC_PRIVATE_LENGTH = 2321;
const size_t HQC_CIPHERTEXT_LENGTH = 4433;
const size_t HQC_SECRET_LENGTH = 32;
const char QUAD_DERIVATION_SALT[] = "MoneroPq-Quad-Envelope-v1";

// wraps the raw Ed25519 public key in the SPKI form the format carries
std::vector<uint8_t> wrap_ed25519_spki(const uint8_t* raw, size_t length) {
  std::vector<uint8_t> out(sizeof(ED25519_SPKI_PREFIX) + length);
  memcpy(out.data(), ED25519_SPKI_PREFIX, sizeof(ED25519_SPKI_PREFIX));
  memcpy(out.data() + sizeof(ED25519_SPKI_PREFIX), raw, length);
  return out;
}

// reads the Ed25519 public key from the SPKI wrapping the format carries
// the Ed25519 keys from the raw thirty-two bytes of each half, through the direct interfaces
// the openssl three-and-later name for raw keys
evp_pkey ed25519_public_from_raw(const uint8_t* raw) {
  EVP_PKEY* raw_key = EVP_PKEY_new_raw_public_key_ex(nullptr, "ED25519", nullptr, raw, 32);
  if (raw_key == nullptr) fail_uniform();
  return evp_pkey(raw_key);
}

evp_pkey ed25519_private_from_raw(const uint8_t* raw) {
  EVP_PKEY* raw_key = EVP_PKEY_new_raw_private_key_ex(nullptr, "ED25519", nullptr, raw, 32);
  if (raw_key == nullptr) fail_uniform();
  return evp_pkey(raw_key);
}

// generates an Ed25519 key pair whose halves the caller wraps for the format
evp_pkey generate_ed25519() {
  evp_pkey_ctx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
  if (ctx == nullptr) throw std::runtime_error("the Ed25519 context did not open");
  if (EVP_PKEY_keygen_init(ctx.get()) <= 0) throw std::runtime_error("the Ed25519 keygen did not start");
  EVP_PKEY* raw = nullptr;
  if (EVP_PKEY_keygen(ctx.get(), &raw) <= 0) throw std::runtime_error("the Ed25519 keygen failed");
  return evp_pkey(raw);
}

// the Ed25519 public key in the SPKI wrapping the format carries
std::vector<uint8_t> encode_ed25519_public(EVP_PKEY* key) {
  size_t raw_length = 32;
  uint8_t raw[32];
  if (EVP_PKEY_get_raw_public_key(key, raw, &raw_length) <= 0)
    throw std::runtime_error("the Ed25519 public key did not read");
  return wrap_ed25519_spki(raw, raw_length);
}

// the Ed25519 private key in the PKCS#8 wrapping the format carries
std::vector<uint8_t> encode_ed25519_private(EVP_PKEY* key) {
  size_t raw_length = 32;
  uint8_t raw[32];
  if (EVP_PKEY_get_raw_private_key(key, raw, &raw_length) <= 0)
    throw std::runtime_error("the Ed25519 private key did not read");
  std::vector<uint8_t> out(sizeof(ED25519_PKCS8_PREFIX) + raw_length);
  memcpy(out.data(), ED25519_PKCS8_PREFIX, sizeof(ED25519_PKCS8_PREFIX));
  memcpy(out.data() + sizeof(ED25519_PKCS8_PREFIX), raw, raw_length);
  return out;
}

// reads the Ed25519 public key from the SPKI wrapping the format carries
evp_pkey read_ed25519_public(const uint8_t* encoded, size_t length) {
  if (length != ED25519_PUBLIC_LENGTH ||
      memcmp(encoded, ED25519_SPKI_PREFIX, sizeof(ED25519_SPKI_PREFIX)) != 0) fail_uniform();
  return ed25519_public_from_raw(encoded + sizeof(ED25519_SPKI_PREFIX));
}

// the Ed25519 signature over the message with the private key in its PKCS#8 wrapping
std::vector<uint8_t> ed25519_sign(const uint8_t* encoded_private, size_t private_length,
                                  const uint8_t* message, size_t message_length) {
  if (private_length != ED25519_PRIVATE_LENGTH ||
      memcmp(encoded_private, ED25519_PKCS8_PREFIX, sizeof(ED25519_PKCS8_PREFIX)) != 0)
    throw std::runtime_error("the Ed25519 private key is not the PKCS#8 the format names");
  const uint8_t* raw = encoded_private + sizeof(ED25519_PKCS8_PREFIX);
  evp_pkey key = ed25519_private_from_raw(raw);

  EVP_MD_CTX* md_raw = EVP_MD_CTX_new();
  if (md_raw == nullptr) fail_uniform();
  std::unique_ptr<EVP_MD_CTX, openssl_deleter<EVP_MD_CTX, EVP_MD_CTX_free>> ctx(md_raw);
  size_t signature_length = 0;
  if (EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) <= 0 ||
      EVP_DigestSign(ctx.get(), nullptr, &signature_length, message, message_length) <= 0) fail_uniform();
  std::vector<uint8_t> signature(signature_length);
  if (EVP_DigestSign(ctx.get(), signature.data(), &signature_length, message, message_length) <= 0) fail_uniform();
  signature.resize(signature_length);
  return signature;
}

// the Ed25519 verification of the signature over the message with the public key in its SPKI
bool ed25519_verify(const uint8_t* encoded_public, size_t public_length,
                    const uint8_t* message, size_t message_length,
                    const uint8_t* signature, size_t signature_length) {
  if (public_length != ED25519_PUBLIC_LENGTH ||
      memcmp(encoded_public, ED25519_SPKI_PREFIX, sizeof(ED25519_SPKI_PREFIX)) != 0) return false;
  const uint8_t* raw = encoded_public + sizeof(ED25519_SPKI_PREFIX);
  evp_pkey key = ed25519_public_from_raw(raw);

  EVP_MD_CTX* md_raw = EVP_MD_CTX_new();
  if (md_raw == nullptr) return false;
  std::unique_ptr<EVP_MD_CTX, openssl_deleter<EVP_MD_CTX, EVP_MD_CTX_free>> ctx(md_raw);
  if (EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) <= 0) return false;
  return EVP_DigestVerify(ctx.get(), signature, signature_length, message, message_length) == 1;
}

// the transcript both signatures of the second entry cover: the version, both public keys, the
// inner envelope, in the order the format names
std::vector<uint8_t> build_authenticated_transcript(const uint8_t* ed25519_public, size_t ed25519_public_length,
                                                    const uint8_t* mldsa65_public, size_t mldsa65_public_length,
                                                    const uint8_t* inner, size_t inner_length) {
  std::vector<uint8_t> transcript;
  transcript.push_back(AUTHENTICATED_VERSION);
  append_field(transcript, ed25519_public, ed25519_public_length);
  append_field(transcript, mldsa65_public, mldsa65_public_length);
  append_field(transcript, inner, inner_length);
  return transcript;
}

// the three-way derivation: the 768, the 1024, the classical, in the order the format names
std::vector<uint8_t> derive_triple_session_key(const uint8_t* pq_secret_768, size_t length_768,
                                               const uint8_t* pq_secret_1024, size_t length_1024,
                                               const uint8_t* classical_secret, size_t classical_length,
                                               const uint8_t* aad, size_t aad_length) {
  wiped_buffer all{[&] {
    std::vector<uint8_t> concatenation(length_768 + length_1024 + classical_length);
    memcpy(concatenation.data(), pq_secret_768, length_768);
    memcpy(concatenation.data() + length_768, pq_secret_1024, length_1024);
    memcpy(concatenation.data() + length_768 + length_1024, classical_secret, classical_length);
    return concatenation;
  }()};

  evp_pkey_ctx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
  if (ctx == nullptr) throw std::runtime_error("the derivation did not open");
  if (EVP_PKEY_derive_init(ctx.get()) <= 0) throw std::runtime_error("the derivation did not start");
  if (EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) <= 0) throw std::runtime_error("the derivation rejected its digest");
  if (EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), reinterpret_cast<const unsigned char*>(DERIVATION_SALT),
                                   static_cast<int>(strlen(DERIVATION_SALT))) <= 0)
    throw std::runtime_error("the derivation rejected its salt");
  if (EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), const_cast<uint8_t*>(all.data()), static_cast<int>(all.size())) <= 0)
    throw std::runtime_error("the derivation rejected its secrets");
  if (aad_length > 0 && EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), aad, static_cast<int>(aad_length)) <= 0)
    throw std::runtime_error("the derivation rejected its info");

  std::vector<uint8_t> session_key(SESSION_KEY_LENGTH);
  size_t length = SESSION_KEY_LENGTH;
  if (EVP_PKEY_derive(ctx.get(), session_key.data(), &length) <= 0) throw std::runtime_error("the derivation failed");
  return session_key;
}

// the four-way derivation: the 768, the 1024, the hqc, the classical, in the order the
// format names, under this entry's own salt domain -- the per-shape discipline
std::vector<uint8_t> derive_quad_session_key(const uint8_t* pq_secret_768, size_t length_768,
                                             const uint8_t* pq_secret_1024, size_t length_1024,
                                             const uint8_t* hqc_secret, size_t hqc_length,
                                             const uint8_t* classical_secret, size_t classical_length,
                                             const uint8_t* aad, size_t aad_length) {
  wiped_buffer all{[&] {
    std::vector<uint8_t> concatenation(length_768 + length_1024 + hqc_length + classical_length);
    memcpy(concatenation.data(), pq_secret_768, length_768);
    memcpy(concatenation.data() + length_768, pq_secret_1024, length_1024);
    memcpy(concatenation.data() + length_768 + length_1024, hqc_secret, hqc_length);
    memcpy(concatenation.data() + length_768 + length_1024 + hqc_length, classical_secret, classical_length);
    return concatenation;
  }()};

  evp_pkey_ctx ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
  if (ctx == nullptr) throw std::runtime_error("the derivation did not open");
  if (EVP_PKEY_derive_init(ctx.get()) <= 0) throw std::runtime_error("the derivation did not start");
  if (EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) <= 0) throw std::runtime_error("the derivation rejected its digest");
  if (EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), reinterpret_cast<const unsigned char*>(QUAD_DERIVATION_SALT),
                                   static_cast<int>(sizeof(QUAD_DERIVATION_SALT) - 1)) <= 0)
    throw std::runtime_error("the derivation rejected its salt");
  if (EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), const_cast<uint8_t*>(all.data()), static_cast<int>(all.size())) <= 0)
    throw std::runtime_error("the derivation rejected its secrets");
  if (aad_length > 0 && EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), aad, static_cast<int>(aad_length)) <= 0)
    throw std::runtime_error("the derivation rejected its info");

  std::vector<uint8_t> session_key(SESSION_KEY_LENGTH);
  size_t length = SESSION_KEY_LENGTH;
  if (EVP_PKEY_derive(ctx.get(), session_key.data(), &length) <= 0) throw std::runtime_error("the derivation failed");
  return session_key;
}

MONERO_EXPORT monero_result monero_pq_generate_signing_keypair(monero_pq_signing_keypair* keypair_out) {
  if (keypair_out == nullptr) {
    monero_c::set_null_error("keypair_out");
    return MONERO_ERROR;
  }
  memset(keypair_out, 0, sizeof(*keypair_out));
  return monero_c::guard([&] {
    // the Ed25519 half: a raw key pair wrapped in the encodings the format carries
    evp_pkey ed = generate_ed25519();
    std::vector<uint8_t> ed_public = encode_ed25519_public(ed.get());
    std::vector<uint8_t> ed_private = encode_ed25519_private(ed.get());

    // the ML-DSA-65 half: the PQClean key pair in its native encoding
    std::vector<uint8_t> mldsa_public(MLDSA65_PUBLIC_LENGTH);
    wiped_buffer mldsa_private{std::vector<uint8_t>(MLDSA65_PRIVATE_LENGTH)};
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_keypair(mldsa_public.data(), const_cast<uint8_t*>(mldsa_private.data())) != 0)
      throw std::runtime_error("the ML-DSA-65 keygen failed");

    monero_pq_signing_keypair built{};
    try {
      built.ed25519_public = dup_bytes(ed_public.data(), ed_public.size());
      built.ed25519_public_length = ed_public.size();
      built.ed25519_private = dup_bytes(ed_private.data(), ed_private.size());
      built.ed25519_private_length = ed_private.size();
      built.mldsa65_public = dup_bytes(mldsa_public.data(), mldsa_public.size());
      built.mldsa65_public_length = mldsa_public.size();
      built.mldsa65_private = dup_bytes(mldsa_private.data(), mldsa_private.size());
      built.mldsa65_private_length = mldsa_private.size();
    } catch (...) {
      free(built.ed25519_public);
      if (built.ed25519_private != nullptr) wipe(built.ed25519_private, built.ed25519_private_length);
      free(built.ed25519_private);
      free(built.mldsa65_public);
      if (built.mldsa65_private != nullptr) wipe(built.mldsa65_private, built.mldsa65_private_length);
      free(built.mldsa65_private);
      throw;
    }
    *keypair_out = built;
  });
}

// the derivation context of the authenticated shape's inner envelope: the inner is never a
// valid standalone envelope of the first entry, so a wrapper stripped off cannot downgrade
// the reader to a v1 open with the sender's authentication silently gone
static const char AUTHENTICATED_INNER_CONTEXT[] = "MoneroPq-Authenticated-Inner";

MONERO_EXPORT monero_result monero_pq_encrypt(const uint8_t* x25519_public, size_t x25519_public_length,
                                const uint8_t* mlkem768_public, size_t mlkem768_public_length,
                                const uint8_t* plaintext, size_t plaintext_length,
                                const uint8_t* aad, size_t aad_length,
                                uint8_t** envelope_out, size_t* out_envelope_length) {
  return encrypt_internal(x25519_public, x25519_public_length, mlkem768_public, mlkem768_public_length,
                          plaintext, plaintext_length, aad, aad_length, envelope_out, out_envelope_length,
                          nullptr, 0);
}

MONERO_EXPORT monero_result monero_pq_decrypt(const uint8_t* x25519_private, size_t x25519_private_length,
                                const uint8_t* mlkem768_private, size_t mlkem768_private_length,
                                const uint8_t* envelope, size_t envelope_length,
                                const uint8_t* aad, size_t aad_length,
                                uint8_t** plaintext_out, size_t* out_plaintext_length) {
  return decrypt_internal(x25519_private, x25519_private_length, mlkem768_private, mlkem768_private_length,
                          envelope, envelope_length, aad, aad_length, plaintext_out, out_plaintext_length,
                          nullptr, 0);
}

MONERO_EXPORT monero_result monero_pq_seal_authenticated(
    const uint8_t* x25519_public, size_t x25519_public_length,
    const uint8_t* mlkem768_public, size_t mlkem768_public_length,
    const uint8_t* ed25519_public, size_t ed25519_public_length,
    const uint8_t* mldsa65_public, size_t mldsa65_public_length,
    const uint8_t* ed25519_private, size_t ed25519_private_length,
    const uint8_t* mldsa65_private, size_t mldsa65_private_length,
    const uint8_t* plaintext, size_t plaintext_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** envelope_out, size_t* out_envelope_length) {
  monero_c::reset_out(envelope_out);
  monero_c::reset_out(out_envelope_length);
  if (!monero_c::require(x25519_public, "x25519_public")) return MONERO_ERROR;
  if (!monero_c::require(mlkem768_public, "mlkem768_public")) return MONERO_ERROR;
  if (!monero_c::require(ed25519_public, "ed25519_public")) return MONERO_ERROR;
  if (!monero_c::require(mldsa65_public, "mldsa65_public")) return MONERO_ERROR;
  if (!monero_c::require(ed25519_private, "ed25519_private")) return MONERO_ERROR;
  if (!monero_c::require(mldsa65_private, "mldsa65_private")) return MONERO_ERROR;
  if (!monero_c::require(plaintext, "plaintext") && plaintext_length > 0) return MONERO_ERROR;
  if (!aad_is_well_formed(aad, aad_length)) {
    monero_c::set_null_error("aad");
    return MONERO_ERROR;
  }
  if (!length_fits_the_int(aad_length) || !length_fits_the_int(plaintext_length)) {
    monero_c::set_last_error("the lengths of the seal do not fit the two gibibytes the interfaces address");
    return MONERO_ERROR;
  }
  if (!monero_c::require(envelope_out, "envelope_out")) return MONERO_ERROR;
  if (!monero_c::require(out_envelope_length, "out_envelope_length")) return MONERO_ERROR;
  return monero_c::guard([&] {
    if (ed25519_public_length != ED25519_PUBLIC_LENGTH || mldsa65_public_length != MLDSA65_PUBLIC_LENGTH)
      throw std::invalid_argument("the sender's public keys are not the lengths the second entry names");
    if (ed25519_private_length != ED25519_PRIVATE_LENGTH || mldsa65_private_length != MLDSA65_PRIVATE_LENGTH)
      throw std::invalid_argument("the sender's private keys are not the lengths the second entry names");

    // the inner envelope: the first entry's own seal, called as the composition it is
    uint8_t* inner_raw = nullptr;
    size_t inner_length = 0;
    if (encrypt_internal(x25519_public, x25519_public_length, mlkem768_public, mlkem768_public_length,
                          plaintext, plaintext_length, aad, aad_length, &inner_raw, &inner_length,
                          reinterpret_cast<const uint8_t*>(AUTHENTICATED_INNER_CONTEXT),
                          sizeof(AUTHENTICATED_INNER_CONTEXT) - 1) != MONERO_OK)
      throw std::runtime_error("the inner envelope did not seal");
    std::vector<uint8_t> inner(inner_raw, inner_raw + inner_length);
    monero_pq_free_bytes(inner_raw);

    // the transcript both signatures cover, then the signatures themselves
    std::vector<uint8_t> transcript = build_authenticated_transcript(ed25519_public, ed25519_public_length,
                                                                    mldsa65_public, mldsa65_public_length,
                                                                    inner.data(), inner.size());
    std::vector<uint8_t> ed_signature = ed25519_sign(ed25519_private, ed25519_private_length,
                                                     transcript.data(), transcript.size());
    std::vector<uint8_t> mldsa_signature(MLDSA65_SIGNATURE_LENGTH);
    size_t mldsa_signature_length = MLDSA65_SIGNATURE_LENGTH;
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_signature(mldsa_signature.data(), &mldsa_signature_length,
                                                    transcript.data(), transcript.size(), mldsa65_private) != 0)
      fail_uniform();
    mldsa_signature.resize(mldsa_signature_length);

    std::vector<uint8_t> envelope;
    envelope.push_back(AUTHENTICATED_VERSION);
    append_field(envelope, ed25519_public, ed25519_public_length);
    append_field(envelope, mldsa65_public, mldsa65_public_length);
    append_field(envelope, ed_signature.data(), ed_signature.size());
    append_field(envelope, mldsa_signature.data(), mldsa_signature.size());
    append_field(envelope, inner.data(), inner.size());
    *envelope_out = dup_bytes(envelope.data(), envelope.size());
    *out_envelope_length = envelope.size();
  });
}

MONERO_EXPORT monero_result monero_pq_open_authenticated(
    const uint8_t* x25519_private, size_t x25519_private_length,
    const uint8_t* mlkem768_private, size_t mlkem768_private_length,
    const uint8_t* ed25519_public, size_t ed25519_public_length,
    const uint8_t* mldsa65_public, size_t mldsa65_public_length,
    const uint8_t* envelope, size_t envelope_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** plaintext_out, size_t* out_plaintext_length) {
  monero_c::reset_out(plaintext_out);
  monero_c::reset_out(out_plaintext_length);
  if (!monero_c::require(x25519_private, "x25519_private")) return MONERO_ERROR;
  if (!monero_c::require(mlkem768_private, "mlkem768_private")) return MONERO_ERROR;
  if (!monero_c::require(ed25519_public, "ed25519_public")) return MONERO_ERROR;
  if (!monero_c::require(mldsa65_public, "mldsa65_public")) return MONERO_ERROR;
  if (!monero_c::require(envelope, "envelope")) return MONERO_ERROR;
  if (!aad_is_well_formed(aad, aad_length)) {
    monero_c::set_null_error("aad");
    return MONERO_ERROR;
  }
  if (!length_fits_the_int(aad_length) || !length_fits_the_int(envelope_length)) {
    monero_c::set_last_error("the lengths of the open do not fit the two gibibytes the interfaces address");
    return MONERO_ERROR;
  }
  if (!monero_c::require(plaintext_out, "plaintext_out")) return MONERO_ERROR;
  if (!monero_c::require(out_plaintext_length, "out_plaintext_length")) return MONERO_ERROR;
  return monero_c::guard([&] {
    if (envelope_length < 1 || envelope[0] != AUTHENTICATED_VERSION) fail_uniform();
    const uint8_t* cursor = envelope + 1;
    const uint8_t* end = envelope + envelope_length;
    std::vector<uint8_t> envelope_ed_public = parse_field(cursor, end);
    std::vector<uint8_t> envelope_mldsa_public = parse_field(cursor, end);
    std::vector<uint8_t> envelope_ed_signature = parse_field(cursor, end);
    std::vector<uint8_t> envelope_mldsa_signature = parse_field(cursor, end);
    std::vector<uint8_t> inner = parse_field(cursor, end);
    if (cursor != end) fail_uniform();
    if (envelope_ed_public.size() != ED25519_PUBLIC_LENGTH) fail_uniform();
    if (envelope_mldsa_public.size() != MLDSA65_PUBLIC_LENGTH) fail_uniform();
    if (envelope_ed_signature.size() != ED25519_SIGNATURE_LENGTH) fail_uniform();
    if (envelope_mldsa_signature.size() != MLDSA65_SIGNATURE_LENGTH) fail_uniform();

    // the sender's keys in the envelope must be the keys the reader holds: the signature binds
    // the transcript, and the reader's binding names whose signature it accepts
    if (envelope_ed_public.size() != ed25519_public_length ||
        memcmp(envelope_ed_public.data(), ed25519_public, ed25519_public_length) != 0) fail_uniform();
    if (envelope_mldsa_public.size() != mldsa65_public_length ||
        memcmp(envelope_mldsa_public.data(), mldsa65_public, mldsa65_public_length) != 0) fail_uniform();

    // both signatures must hold: either failure answers the uniform rejection
    std::vector<uint8_t> transcript = build_authenticated_transcript(envelope_ed_public.data(), envelope_ed_public.size(),
                                                                     envelope_mldsa_public.data(), envelope_mldsa_public.size(),
                                                                     inner.data(), inner.size());
    if (!ed25519_verify(envelope_ed_public.data(), envelope_ed_public.size(),
                        transcript.data(), transcript.size(),
                        envelope_ed_signature.data(), envelope_ed_signature.size())) fail_uniform();
    if (PQCLEAN_MLDSA65_CLEAN_crypto_sign_verify(envelope_mldsa_signature.data(), envelope_mldsa_signature.size(),
                                                 transcript.data(), transcript.size(),
                                                 envelope_mldsa_public.data()) != 0) fail_uniform();

    // the inner envelope opens under the recipient's private halves
    uint8_t* opened_raw = nullptr;
    size_t opened_length = 0;
    if (decrypt_internal(x25519_private, x25519_private_length, mlkem768_private, mlkem768_private_length,
                          inner.data(), inner.size(), aad, aad_length, &opened_raw, &opened_length,
                          reinterpret_cast<const uint8_t*>(AUTHENTICATED_INNER_CONTEXT),
                          sizeof(AUTHENTICATED_INNER_CONTEXT) - 1) != MONERO_OK)
      fail_uniform();
    // the ownership passes to the caller's out-params, which the guard resets on the failure
    *plaintext_out = opened_raw;
    *out_plaintext_length = opened_length;
  });
}

MONERO_EXPORT void monero_pq_free_signing_keypair(monero_pq_signing_keypair* keypair) {
  if (keypair == nullptr) return;
  if (keypair->ed25519_private != nullptr) wipe(keypair->ed25519_private, keypair->ed25519_private_length);
  if (keypair->mldsa65_private != nullptr) wipe(keypair->mldsa65_private, keypair->mldsa65_private_length);
  free(keypair->ed25519_public);
  free(keypair->ed25519_private);
  free(keypair->mldsa65_public);
  free(keypair->mldsa65_private);
  memset(keypair, 0, sizeof(*keypair));
}

MONERO_EXPORT monero_result monero_pq_generate_triple_keypair(monero_pq_triple_keypair* keypair_out) {
  if (keypair_out == nullptr) {
    monero_c::set_null_error("keypair_out");
    return MONERO_ERROR;
  }
  memset(keypair_out, 0, sizeof(*keypair_out));
  return monero_c::guard([&] {
    // the X25519 half, wrapped in the encodings the format carries
    evp_pkey x25519 = generate_x25519();
    uint8_t* public_encoded = nullptr;
    int public_length = i2d_PUBKEY(x25519.get(), &public_encoded);
    if (public_length <= 0) throw std::runtime_error("the x25519 public key did not encode");
    secret_bytes public_bytes{public_encoded, static_cast<size_t>(public_length)};
    uint8_t* private_info = nullptr;
    const uint8_t* private_cursor = nullptr;
    uint8_t* private_encoded = nullptr;
    int private_length = 0;
    PKCS8_PRIV_KEY_INFO* info = EVP_PKEY2PKCS8(x25519.get());
    if (info == nullptr) throw std::runtime_error("the x25519 private key did not encode");
    private_length = i2d_PKCS8_PRIV_KEY_INFO(info, &private_encoded);
    PKCS8_PRIV_KEY_INFO_free(info);
    if (private_length <= 0) throw std::runtime_error("the x25519 private key did not encode");
    secret_bytes private_bytes{private_encoded, static_cast<size_t>(private_length)};

    // the two lattice halves: the PQClean key pairs in their native encodings
    std::vector<uint8_t> mlkem768_public(MLKEM768_PUBLIC_LENGTH);
    wiped_buffer mlkem768_private{std::vector<uint8_t>(MLKEM768_PRIVATE_LENGTH)};
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(mlkem768_public.data(), const_cast<uint8_t*>(mlkem768_private.data())) != 0)
      throw std::runtime_error("the ML-KEM-768 keygen failed");
    std::vector<uint8_t> mlkem1024_public(MLKEM1024_PUBLIC_LENGTH);
    wiped_buffer mlkem1024_private{std::vector<uint8_t>(MLKEM1024_PRIVATE_LENGTH)};
    if (PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(mlkem1024_public.data(), const_cast<uint8_t*>(mlkem1024_private.data())) != 0)
      throw std::runtime_error("the ML-KEM-1024 keygen failed");

    monero_pq_triple_keypair built{};
    try {
      built.x25519_public = dup_bytes(public_bytes.get(), public_bytes.size());
      built.x25519_public_length = public_bytes.size();
      built.x25519_private = dup_bytes(private_bytes.get(), private_bytes.size());
      built.x25519_private_length = private_bytes.size();
      built.mlkem768_public = dup_bytes(mlkem768_public.data(), mlkem768_public.size());
      built.mlkem768_public_length = mlkem768_public.size();
      built.mlkem768_private = dup_bytes(mlkem768_private.data(), mlkem768_private.size());
      built.mlkem768_private_length = mlkem768_private.size();
      built.mlkem1024_public = dup_bytes(mlkem1024_public.data(), mlkem1024_public.size());
      built.mlkem1024_public_length = mlkem1024_public.size();
      built.mlkem1024_private = dup_bytes(mlkem1024_private.data(), mlkem1024_private.size());
      built.mlkem1024_private_length = mlkem1024_private.size();
    } catch (...) {
      free(built.x25519_public);
      if (built.x25519_private != nullptr) wipe(built.x25519_private, built.x25519_private_length);
      free(built.x25519_private);
      free(built.mlkem768_public);
      if (built.mlkem768_private != nullptr) wipe(built.mlkem768_private, built.mlkem768_private_length);
      free(built.mlkem768_private);
      free(built.mlkem1024_public);
      if (built.mlkem1024_private != nullptr) wipe(built.mlkem1024_private, built.mlkem1024_private_length);
      free(built.mlkem1024_private);
      throw;
    }
    *keypair_out = built;
  });
}

MONERO_EXPORT monero_result monero_pq_encrypt_triple(
    const uint8_t* x25519_public, size_t x25519_public_length,
    const uint8_t* mlkem768_public, size_t mlkem768_public_length,
    const uint8_t* mlkem1024_public, size_t mlkem1024_public_length,
    const uint8_t* plaintext, size_t plaintext_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** envelope_out, size_t* out_envelope_length) {
  monero_c::reset_out(envelope_out);
  monero_c::reset_out(out_envelope_length);
  if (!monero_c::require(x25519_public, "x25519_public")) return MONERO_ERROR;
  if (!monero_c::require(mlkem768_public, "mlkem768_public")) return MONERO_ERROR;
  if (!monero_c::require(mlkem1024_public, "mlkem1024_public")) return MONERO_ERROR;
  if (!monero_c::require(plaintext, "plaintext") && plaintext_length > 0) return MONERO_ERROR;
  if (!aad_is_well_formed(aad, aad_length)) {
    monero_c::set_null_error("aad");
    return MONERO_ERROR;
  }
  if (!length_fits_the_int(aad_length) || !length_fits_the_int(plaintext_length)) {
    monero_c::set_last_error("the lengths of the seal do not fit the two gibibytes the interfaces address");
    return MONERO_ERROR;
  }
  if (!monero_c::require(envelope_out, "envelope_out")) return MONERO_ERROR;
  if (!monero_c::require(out_envelope_length, "out_envelope_length")) return MONERO_ERROR;
  return monero_c::guard([&] {
    if (mlkem768_public_length != MLKEM768_PUBLIC_LENGTH)
      throw std::invalid_argument("the ML-KEM-768 public key is not the 1184 bytes the spec names");
    if (mlkem1024_public_length != MLKEM1024_PUBLIC_LENGTH)
      throw std::invalid_argument("the ML-KEM-1024 public key is not the 1568 bytes the spec names");

    // the two post-quantum halves: the encapsulations to both the recipient's lattice keys
    std::vector<uint8_t> ciphertext768(MLKEM768_CIPHERTEXT_LENGTH);
    wiped_buffer pq_secret_768{std::vector<uint8_t>(MLKEM768_SECRET_LENGTH)};
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ciphertext768.data(), const_cast<uint8_t*>(pq_secret_768.data()), mlkem768_public) != 0)
      fail_uniform();
    std::vector<uint8_t> ciphertext1024(MLKEM1024_CIPHERTEXT_LENGTH);
    wiped_buffer pq_secret_1024{std::vector<uint8_t>(32)};
    if (PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc(ciphertext1024.data(), const_cast<uint8_t*>(pq_secret_1024.data()), mlkem1024_public) != 0)
      fail_uniform();

    // the classical half: an ephemeral X25519 whose public key the envelope carries
    evp_pkey ephemeral = generate_x25519();
    evp_pkey recipient_public = read_x25519_public(x25519_public, x25519_public_length);
    wiped_buffer classical_secret{x25519_agree(ephemeral.get(), recipient_public.get())};
    uint8_t* ephemeral_encoded = nullptr;
    int ephemeral_length = i2d_PUBKEY(ephemeral.get(), &ephemeral_encoded);
    if (ephemeral_length <= 0) fail_uniform();
    x509_bytes ephemeral_bytes(ephemeral_encoded);

    // the three-way derivation, whose answer the guard wipes too
    wiped_buffer session_key{derive_triple_session_key(pq_secret_768.data(), pq_secret_768.size(),
                                                       pq_secret_1024.data(), pq_secret_1024.size(),
                                                       classical_secret.data(), classical_secret.size(),
                                                       aad, aad_length)};

    // the seal: AES-256-GCM over the payload, the associated data, and all the public parts
    uint8_t nonce[NONCE_LENGTH];
    if (RAND_bytes(nonce, static_cast<int>(NONCE_LENGTH)) != 1) throw std::runtime_error("the nonce did not generate");
    evp_cipher_ctx ctx(EVP_CIPHER_CTX_new());
    if (ctx == nullptr) fail_uniform();
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) <= 0) fail_uniform();
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, NONCE_LENGTH, nullptr) <= 0) fail_uniform();
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, session_key.data(), nonce) <= 0) fail_uniform();
    // the version byte joins the authentication, the phase 0.1 consistency
    const uint8_t version_byte = TRIPLE_VERSION;
    int version_out_length = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &version_out_length, &version_byte, 1) <= 0) fail_uniform();
    int aad_out_length = 0;
    if (aad_length > 0 && EVP_EncryptUpdate(ctx.get(), nullptr, &aad_out_length, aad, static_cast<int>(aad_length)) <= 0) fail_uniform();
    int ephemeral_out_length = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &ephemeral_out_length, ephemeral_bytes.get(), static_cast<int>(ephemeral_length)) <= 0) fail_uniform();
    int ct768_out_length = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &ct768_out_length, ciphertext768.data(), static_cast<int>(ciphertext768.size())) <= 0) fail_uniform();
    int ct1024_out_length = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &ct1024_out_length, ciphertext1024.data(), static_cast<int>(ciphertext1024.size())) <= 0) fail_uniform();
    std::vector<uint8_t> sealed(plaintext_length + GCM_TAG_LENGTH);
    int sealed_length = 0;
    if (plaintext_length > 0 && EVP_EncryptUpdate(ctx.get(), sealed.data(), &sealed_length, plaintext, static_cast<int>(plaintext_length)) <= 0) fail_uniform();
    int encrypt_final_length = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), sealed.data() + sealed_length, &encrypt_final_length) <= 0) fail_uniform();
    sealed_length += encrypt_final_length;
    uint8_t tag[GCM_TAG_LENGTH];
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, GCM_TAG_LENGTH, tag) <= 0) fail_uniform();
    memcpy(sealed.data() + sealed_length, tag, GCM_TAG_LENGTH);
    sealed.resize(sealed_length + GCM_TAG_LENGTH);

    std::vector<uint8_t> envelope;
    envelope.push_back(TRIPLE_VERSION);
    append_field(envelope, ephemeral_bytes.get(), static_cast<size_t>(ephemeral_length));
    append_field(envelope, ciphertext768.data(), ciphertext768.size());
    append_field(envelope, ciphertext1024.data(), ciphertext1024.size());
    append_field(envelope, nonce, NONCE_LENGTH);
    append_field(envelope, sealed.data(), sealed.size());
    *envelope_out = dup_bytes(envelope.data(), envelope.size());
    *out_envelope_length = envelope.size();
  });
}

MONERO_EXPORT monero_result monero_pq_decrypt_triple(
    const uint8_t* x25519_private, size_t x25519_private_length,
    const uint8_t* mlkem768_private, size_t mlkem768_private_length,
    const uint8_t* mlkem1024_private, size_t mlkem1024_private_length,
    const uint8_t* envelope, size_t envelope_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** plaintext_out, size_t* out_plaintext_length) {
  monero_c::reset_out(plaintext_out);
  monero_c::reset_out(out_plaintext_length);
  if (!monero_c::require(x25519_private, "x25519_private")) return MONERO_ERROR;
  if (!monero_c::require(mlkem768_private, "mlkem768_private")) return MONERO_ERROR;
  if (!monero_c::require(mlkem1024_private, "mlkem1024_private")) return MONERO_ERROR;
  if (!monero_c::require(envelope, "envelope")) return MONERO_ERROR;
  if (!aad_is_well_formed(aad, aad_length)) {
    monero_c::set_null_error("aad");
    return MONERO_ERROR;
  }
  if (!length_fits_the_int(aad_length) || !length_fits_the_int(envelope_length)) {
    monero_c::set_last_error("the lengths of the open do not fit the two gibibytes the interfaces address");
    return MONERO_ERROR;
  }
  if (!monero_c::require(plaintext_out, "plaintext_out")) return MONERO_ERROR;
  if (!monero_c::require(out_plaintext_length, "out_plaintext_length")) return MONERO_ERROR;
  return monero_c::guard([&] {
    if (envelope_length < 1 || envelope[0] != TRIPLE_VERSION) fail_uniform();
    const uint8_t* cursor = envelope + 1;
    const uint8_t* end = envelope + envelope_length;
    std::vector<uint8_t> ephemeral_public_bytes = parse_field(cursor, end);
    std::vector<uint8_t> ciphertext768 = parse_field(cursor, end);
    std::vector<uint8_t> ciphertext1024 = parse_field(cursor, end);
    std::vector<uint8_t> nonce = parse_field(cursor, end);
    std::vector<uint8_t> sealed = parse_field(cursor, end);
    if (cursor != end) fail_uniform();
    if (ephemeral_public_bytes.size() != X25519_PUBLIC_LENGTH) fail_uniform();
    if (ciphertext768.size() != MLKEM768_CIPHERTEXT_LENGTH) fail_uniform();
    if (ciphertext1024.size() != MLKEM1024_CIPHERTEXT_LENGTH) fail_uniform();
    if (nonce.size() != NONCE_LENGTH) fail_uniform();
    if (sealed.size() < GCM_TAG_LENGTH) fail_uniform();

    if (mlkem768_private_length != MLKEM768_PRIVATE_LENGTH)
      throw std::invalid_argument("the ML-KEM-768 private key is not the 2400 bytes the spec names");
    if (mlkem1024_private_length != MLKEM1024_PRIVATE_LENGTH)
      throw std::invalid_argument("the ML-KEM-1024 private key is not the 3168 bytes the spec names");

    // the ephemeral's shape before any cryptography runs, so a malformed one pays the parse
    // class's time and the deep failures stay within two percent of each other
    evp_pkey ephemeral_public = read_x25519_public(ephemeral_public_bytes.data(), ephemeral_public_bytes.size());
    evp_pkey recipient_private = read_x25519_private(x25519_private, x25519_private_length);

    // the two decapsulations with the recipient's lattice private keys
    wiped_buffer pq_secret_768{std::vector<uint8_t>(MLKEM768_SECRET_LENGTH)};
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(const_cast<uint8_t*>(pq_secret_768.data()), ciphertext768.data(), mlkem768_private) != 0)
      fail_uniform();
    wiped_buffer pq_secret_1024{std::vector<uint8_t>(32)};
    if (PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(const_cast<uint8_t*>(pq_secret_1024.data()), ciphertext1024.data(), mlkem1024_private) != 0)
      fail_uniform();

    // the classical agreement and the three-way derivation
    wiped_buffer classical_secret{x25519_agree(recipient_private.get(), ephemeral_public.get())};
    wiped_buffer session_key{derive_triple_session_key(pq_secret_768.data(), pq_secret_768.size(),
                                                       pq_secret_1024.data(), pq_secret_1024.size(),
                                                       classical_secret.data(), classical_secret.size(),
                                                       aad, aad_length)};

    // the seal: AES-256-GCM, the associated data covering all the envelope's public parts
    evp_cipher_ctx ctx(EVP_CIPHER_CTX_new());
    if (ctx == nullptr) fail_uniform();
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) <= 0) fail_uniform();
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, NONCE_LENGTH, nullptr) <= 0) fail_uniform();
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, session_key.data(), nonce.data()) <= 0) fail_uniform();
    // the version byte joins the authentication, the phase 0.1 consistency
    const uint8_t version_byte = TRIPLE_VERSION;
    int version_out_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &version_out_length, &version_byte, 1) <= 0) fail_uniform();
    int aad_out_length = 0;
    if (aad_length > 0 && EVP_DecryptUpdate(ctx.get(), nullptr, &aad_out_length, aad, static_cast<int>(aad_length)) <= 0) fail_uniform();
    int ephemeral_out_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &ephemeral_out_length, ephemeral_public_bytes.data(), static_cast<int>(ephemeral_public_bytes.size())) <= 0) fail_uniform();
    int ct768_out_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &ct768_out_length, ciphertext768.data(), static_cast<int>(ciphertext768.size())) <= 0) fail_uniform();
    int ct1024_out_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &ct1024_out_length, ciphertext1024.data(), static_cast<int>(ciphertext1024.size())) <= 0) fail_uniform();
    std::vector<uint8_t> plaintext(sealed.size());
    int plaintext_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), plaintext.data(), &plaintext_length, sealed.data(), static_cast<int>(sealed.size() - GCM_TAG_LENGTH)) <= 0) fail_uniform();
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, GCM_TAG_LENGTH, const_cast<uint8_t*>(sealed.data() + sealed.size() - GCM_TAG_LENGTH)) <= 0) fail_uniform();
    int decrypt_final_length = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + plaintext_length, &decrypt_final_length) <= 0) fail_uniform();
    plaintext_length += decrypt_final_length;
    plaintext.resize(plaintext_length);
    *plaintext_out = dup_bytes(plaintext.data(), plaintext.size());
    *out_plaintext_length = plaintext.size();
  });
}

MONERO_EXPORT monero_result monero_pq_encrypt_quad(
    const uint8_t* x25519_public, size_t x25519_public_length,
    const uint8_t* mlkem768_public, size_t mlkem768_public_length,
    const uint8_t* mlkem1024_public, size_t mlkem1024_public_length,
    const uint8_t* hqc_public, size_t hqc_public_length,
    const uint8_t* plaintext, size_t plaintext_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** envelope_out, size_t* out_envelope_length) {
  monero_c::reset_out(envelope_out);
  monero_c::reset_out(out_envelope_length);
  if (!monero_c::require(x25519_public, "x25519_public")) return MONERO_ERROR;
  if (!monero_c::require(mlkem768_public, "mlkem768_public")) return MONERO_ERROR;
  if (!monero_c::require(mlkem1024_public, "mlkem1024_public")) return MONERO_ERROR;
  if (!monero_c::require(hqc_public, "hqc_public")) return MONERO_ERROR;
  if (!monero_c::require(plaintext, "plaintext") && plaintext_length > 0) return MONERO_ERROR;
  if (!aad_is_well_formed(aad, aad_length)) {
    monero_c::set_null_error("aad");
    return MONERO_ERROR;
  }
  if (!length_fits_the_int(aad_length) || !length_fits_the_int(plaintext_length)) {
    monero_c::set_last_error("the lengths of the seal do not fit the two gibibytes the interfaces address");
    return MONERO_ERROR;
  }
  if (!monero_c::require(envelope_out, "envelope_out")) return MONERO_ERROR;
  if (!monero_c::require(out_envelope_length, "out_envelope_length")) return MONERO_ERROR;
  return monero_c::guard([&] {
    if (mlkem768_public_length != MLKEM768_PUBLIC_LENGTH)
      throw std::invalid_argument("the ML-KEM-768 public key is not the 1184 bytes the spec names");
    if (mlkem1024_public_length != MLKEM1024_PUBLIC_LENGTH)
      throw std::invalid_argument("the ML-KEM-1024 public key is not the 1568 bytes the spec names");
    if (hqc_public_length != HQC_PUBLIC_LENGTH)
      throw std::invalid_argument("the HQC-128 public key is not the 2241 bytes the round-4 shapes name");

    // the two lattice halves
    std::vector<uint8_t> ciphertext768(MLKEM768_CIPHERTEXT_LENGTH);
    wiped_buffer pq_secret_768{std::vector<uint8_t>(MLKEM768_SECRET_LENGTH)};
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ciphertext768.data(), const_cast<uint8_t*>(pq_secret_768.data()), mlkem768_public) != 0)
      fail_uniform();
    std::vector<uint8_t> ciphertext1024(MLKEM1024_CIPHERTEXT_LENGTH);
    wiped_buffer pq_secret_1024{std::vector<uint8_t>(32)};
    if (PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc(ciphertext1024.data(), const_cast<uint8_t*>(pq_secret_1024.data()), mlkem1024_public) != 0)
      fail_uniform();

    std::vector<uint8_t> hqc_ciphertext(HQC_CIPHERTEXT_LENGTH);
    wiped_buffer hqc_secret{std::vector<uint8_t>(HQC_SECRET_LENGTH)};
#ifdef MONERO_C_PQ_NO_HQC
    // the uniform failure answers, and the boundary's message from the exception overwrites
    // anything set here: the platform's missing leg stays a refusal like every other
    fail_uniform();
#else
    // the code-based half: the vendored liboqs (the round-4 shapes, the HQC-1 name)
    OQS_KEM* hqc = OQS_KEM_new("HQC-1");
    if (hqc == nullptr) fail_uniform();
    if (OQS_KEM_encaps(hqc, hqc_ciphertext.data(), const_cast<uint8_t*>(hqc_secret.data()), hqc_public) != OQS_SUCCESS) {
      OQS_KEM_free(hqc);
      fail_uniform();
    }
    OQS_KEM_free(hqc);
#endif

    // the classical half
    evp_pkey ephemeral = generate_x25519();
    evp_pkey recipient_public = read_x25519_public(x25519_public, x25519_public_length);
    wiped_buffer classical_secret{x25519_agree(ephemeral.get(), recipient_public.get())};
    uint8_t* ephemeral_encoded = nullptr;
    int ephemeral_length = i2d_PUBKEY(ephemeral.get(), &ephemeral_encoded);
    if (ephemeral_length <= 0) fail_uniform();
    x509_bytes ephemeral_bytes(ephemeral_encoded);

    wiped_buffer session_key{derive_quad_session_key(pq_secret_768.data(), pq_secret_768.size(),
                                                     pq_secret_1024.data(), pq_secret_1024.size(),
                                                     hqc_secret.data(), hqc_secret.size(),
                                                     classical_secret.data(), classical_secret.size(),
                                                     aad, aad_length)};

    uint8_t nonce[NONCE_LENGTH];
    if (RAND_bytes(nonce, static_cast<int>(NONCE_LENGTH)) != 1) throw std::runtime_error("the nonce did not generate");
    evp_cipher_ctx ctx(EVP_CIPHER_CTX_new());
    if (ctx == nullptr) fail_uniform();
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) <= 0) fail_uniform();
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, NONCE_LENGTH, nullptr) <= 0) fail_uniform();
    if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, session_key.data(), nonce) <= 0) fail_uniform();
    // the version byte joins the authentication, the phase 0.1 consistency
    const uint8_t version_byte = QUAD_VERSION;
    int version_out_length = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &version_out_length, &version_byte, 1) <= 0) fail_uniform();
    int aad_out_length = 0;
    if (aad_length > 0 && EVP_EncryptUpdate(ctx.get(), nullptr, &aad_out_length, aad, static_cast<int>(aad_length)) <= 0) fail_uniform();
    int ephemeral_out_length = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &ephemeral_out_length, ephemeral_bytes.get(), static_cast<int>(ephemeral_length)) <= 0) fail_uniform();
    int ct768_out_length = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &ct768_out_length, ciphertext768.data(), static_cast<int>(ciphertext768.size())) <= 0) fail_uniform();
    int ct1024_out_length = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &ct1024_out_length, ciphertext1024.data(), static_cast<int>(ciphertext1024.size())) <= 0) fail_uniform();
    int hqc_out_length = 0;
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &hqc_out_length, hqc_ciphertext.data(), static_cast<int>(hqc_ciphertext.size())) <= 0) fail_uniform();
    std::vector<uint8_t> sealed(plaintext_length + GCM_TAG_LENGTH);
    int sealed_length = 0;
    if (plaintext_length > 0 && EVP_EncryptUpdate(ctx.get(), sealed.data(), &sealed_length, plaintext, static_cast<int>(plaintext_length)) <= 0) fail_uniform();
    int encrypt_final_length = 0;
    if (EVP_EncryptFinal_ex(ctx.get(), sealed.data() + sealed_length, &encrypt_final_length) <= 0) fail_uniform();
    sealed_length += encrypt_final_length;
    uint8_t tag[GCM_TAG_LENGTH];
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, GCM_TAG_LENGTH, tag) <= 0) fail_uniform();
    memcpy(sealed.data() + sealed_length, tag, GCM_TAG_LENGTH);
    sealed.resize(sealed_length + GCM_TAG_LENGTH);

    std::vector<uint8_t> envelope;
    envelope.push_back(QUAD_VERSION);
    append_field(envelope, ephemeral_bytes.get(), static_cast<size_t>(ephemeral_length));
    append_field(envelope, ciphertext768.data(), ciphertext768.size());
    append_field(envelope, ciphertext1024.data(), ciphertext1024.size());
    append_field(envelope, hqc_ciphertext.data(), hqc_ciphertext.size());
    append_field(envelope, nonce, NONCE_LENGTH);
    append_field(envelope, sealed.data(), sealed.size());
    *envelope_out = dup_bytes(envelope.data(), envelope.size());
    *out_envelope_length = envelope.size();
  });
}

MONERO_EXPORT monero_result monero_pq_decrypt_quad(
    const uint8_t* x25519_private, size_t x25519_private_length,
    const uint8_t* mlkem768_private, size_t mlkem768_private_length,
    const uint8_t* mlkem1024_private, size_t mlkem1024_private_length,
    const uint8_t* hqc_private, size_t hqc_private_length,
    const uint8_t* envelope, size_t envelope_length,
    const uint8_t* aad, size_t aad_length,
    uint8_t** plaintext_out, size_t* out_plaintext_length) {
  monero_c::reset_out(plaintext_out);
  monero_c::reset_out(out_plaintext_length);
  if (!monero_c::require(x25519_private, "x25519_private")) return MONERO_ERROR;
  if (!monero_c::require(mlkem768_private, "mlkem768_private")) return MONERO_ERROR;
  if (!monero_c::require(mlkem1024_private, "mlkem1024_private")) return MONERO_ERROR;
  if (!monero_c::require(hqc_private, "hqc_private")) return MONERO_ERROR;
  if (!monero_c::require(envelope, "envelope")) return MONERO_ERROR;
  if (!aad_is_well_formed(aad, aad_length)) {
    monero_c::set_null_error("aad");
    return MONERO_ERROR;
  }
  if (!length_fits_the_int(aad_length) || !length_fits_the_int(envelope_length)) {
    monero_c::set_last_error("the lengths of the open do not fit the two gibibytes the interfaces address");
    return MONERO_ERROR;
  }
  if (!monero_c::require(plaintext_out, "plaintext_out")) return MONERO_ERROR;
  if (!monero_c::require(out_plaintext_length, "out_plaintext_length")) return MONERO_ERROR;
  return monero_c::guard([&] {
    if (envelope_length < 1 || envelope[0] != QUAD_VERSION) fail_uniform();
    const uint8_t* cursor = envelope + 1;
    const uint8_t* end = envelope + envelope_length;
    std::vector<uint8_t> ephemeral_public_bytes = parse_field(cursor, end);
    std::vector<uint8_t> ciphertext768 = parse_field(cursor, end);
    std::vector<uint8_t> ciphertext1024 = parse_field(cursor, end);
    std::vector<uint8_t> hqc_ciphertext = parse_field(cursor, end);
    std::vector<uint8_t> nonce = parse_field(cursor, end);
    std::vector<uint8_t> sealed = parse_field(cursor, end);
    if (cursor != end) fail_uniform();
    if (ephemeral_public_bytes.size() != X25519_PUBLIC_LENGTH) fail_uniform();
    if (ciphertext768.size() != MLKEM768_CIPHERTEXT_LENGTH) fail_uniform();
    if (ciphertext1024.size() != MLKEM1024_CIPHERTEXT_LENGTH) fail_uniform();
    if (hqc_ciphertext.size() != HQC_CIPHERTEXT_LENGTH) fail_uniform();
    if (nonce.size() != NONCE_LENGTH) fail_uniform();

    wiped_buffer pq_secret_768{std::vector<uint8_t>(MLKEM768_SECRET_LENGTH)};
    if (PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(const_cast<uint8_t*>(pq_secret_768.data()), ciphertext768.data(), mlkem768_private) != 0)
      fail_uniform();
    wiped_buffer pq_secret_1024{std::vector<uint8_t>(32)};
    if (PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(const_cast<uint8_t*>(pq_secret_1024.data()), ciphertext1024.data(), mlkem1024_private) != 0)
      fail_uniform();

    wiped_buffer hqc_secret{std::vector<uint8_t>(HQC_SECRET_LENGTH)};
#ifdef MONERO_C_PQ_NO_HQC
    // the uniform failure answers, and the boundary's message from the exception overwrites
    // anything set here: the platform's missing leg stays a refusal like every other
    fail_uniform();
#else
    OQS_KEM* hqc = OQS_KEM_new("HQC-1");
    if (hqc == nullptr) fail_uniform();
    const OQS_STATUS hqc_status = OQS_KEM_decaps(hqc, const_cast<uint8_t*>(hqc_secret.data()), hqc_ciphertext.data(), hqc_private);
    OQS_KEM_free(hqc);
    if (hqc_status != OQS_SUCCESS) fail_uniform();
#endif

    evp_pkey recipient_private = read_x25519_private(x25519_private, x25519_private_length);
    evp_pkey ephemeral_public = read_x25519_public(ephemeral_public_bytes.data(), ephemeral_public_bytes.size());
    wiped_buffer classical_secret{x25519_agree(recipient_private.get(), ephemeral_public.get())};

    wiped_buffer session_key{derive_quad_session_key(pq_secret_768.data(), pq_secret_768.size(),
                                                     pq_secret_1024.data(), pq_secret_1024.size(),
                                                     hqc_secret.data(), hqc_secret.size(),
                                                     classical_secret.data(), classical_secret.size(),
                                                     aad, aad_length)};

    // the open: AES-256-GCM, the associated data covering all the envelope's public parts
    evp_cipher_ctx ctx(EVP_CIPHER_CTX_new());
    if (ctx == nullptr) fail_uniform();
    if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) <= 0) fail_uniform();
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, NONCE_LENGTH, nullptr) <= 0) fail_uniform();
    if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, session_key.data(), nonce.data()) <= 0) fail_uniform();
    // the version byte joins the authentication, the phase 0.1 consistency
    const uint8_t version_byte = QUAD_VERSION;
    int version_out_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &version_out_length, &version_byte, 1) <= 0) fail_uniform();
    int aad_out_length = 0;
    if (aad_length > 0 && EVP_DecryptUpdate(ctx.get(), nullptr, &aad_out_length, aad, static_cast<int>(aad_length)) <= 0) fail_uniform();
    int ephemeral_out_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &ephemeral_out_length, ephemeral_public_bytes.data(), static_cast<int>(ephemeral_public_bytes.size())) <= 0) fail_uniform();
    int ct768_out_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &ct768_out_length, ciphertext768.data(), static_cast<int>(ciphertext768.size())) <= 0) fail_uniform();
    int ct1024_out_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &ct1024_out_length, ciphertext1024.data(), static_cast<int>(ciphertext1024.size())) <= 0) fail_uniform();
    int hqc_out_length = 0;
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &hqc_out_length, hqc_ciphertext.data(), static_cast<int>(hqc_ciphertext.size())) <= 0) fail_uniform();
    std::vector<uint8_t> plaintext(sealed.size());
    int plaintext_length = 0;
    if (!sealed.empty() && EVP_DecryptUpdate(ctx.get(), plaintext.data(), &plaintext_length, sealed.data(), static_cast<int>(sealed.size() - GCM_TAG_LENGTH)) <= 0) fail_uniform();
    uint8_t tag[GCM_TAG_LENGTH];
    memcpy(tag, sealed.data() + sealed.size() - GCM_TAG_LENGTH, GCM_TAG_LENGTH);
    if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, GCM_TAG_LENGTH, tag) <= 0) fail_uniform();
    int decrypt_final_length = 0;
    if (EVP_DecryptFinal_ex(ctx.get(), plaintext.data() + plaintext_length, &decrypt_final_length) <= 0) fail_uniform();
    plaintext_length += decrypt_final_length;
    plaintext.resize(plaintext_length);
    *plaintext_out = dup_bytes(plaintext.data(), plaintext.size());
    *out_plaintext_length = plaintext.size();
  });
}

MONERO_EXPORT void monero_pq_free_triple_keypair(monero_pq_triple_keypair* keypair) {
  if (keypair == nullptr) return;
  if (keypair->x25519_private != nullptr) wipe(keypair->x25519_private, keypair->x25519_private_length);
  if (keypair->mlkem768_private != nullptr) wipe(keypair->mlkem768_private, keypair->mlkem768_private_length);
  if (keypair->mlkem1024_private != nullptr) wipe(keypair->mlkem1024_private, keypair->mlkem1024_private_length);
  free(keypair->x25519_public);
  free(keypair->x25519_private);
  free(keypair->mlkem768_public);
  free(keypair->mlkem768_private);
  free(keypair->mlkem1024_public);
  free(keypair->mlkem1024_private);
  memset(keypair, 0, sizeof(*keypair));
}

MONERO_EXPORT monero_result monero_pq_generate_quad_keypair(monero_pq_quad_keypair* keypair_out) {
  if (keypair_out == nullptr) {
    monero_c::set_null_error("keypair_out");
    return MONERO_ERROR;
  }
  memset(keypair_out, 0, sizeof(*keypair_out));
  return monero_c::guard([&] {
    // the three shared halves: the triple's generator holds the x25519 and both lattices
    monero_pq_triple_keypair lattice{};
    if (monero_pq_generate_triple_keypair(&lattice) != MONERO_OK) throw std::runtime_error("the triple keygen failed");

#ifdef MONERO_C_PQ_NO_HQC
    throw std::runtime_error("the hqc leg is not built on this platform");
#else
    // the code-based half: the vendored liboqs's round-4 shapes
    OQS_KEM* hqc = OQS_KEM_new("HQC-1");
    if (hqc == nullptr) throw std::runtime_error("the hqc kem did not open");
    std::vector<uint8_t> hqc_public(hqc->length_public_key);
    wiped_buffer hqc_private{std::vector<uint8_t>(hqc->length_secret_key)};
    if (OQS_KEM_keypair(hqc, hqc_public.data(), const_cast<uint8_t*>(hqc_private.data())) != OQS_SUCCESS) {
      OQS_KEM_free(hqc);
      throw std::runtime_error("the hqc keygen failed");
    }
    OQS_KEM_free(hqc);

    monero_pq_quad_keypair built{};
    try {
      built.x25519_public = lattice.x25519_public;
      built.x25519_public_length = lattice.x25519_public_length;
      built.x25519_private = lattice.x25519_private;
      built.x25519_private_length = lattice.x25519_private_length;
      built.mlkem768_public = lattice.mlkem768_public;
      built.mlkem768_public_length = lattice.mlkem768_public_length;
      built.mlkem768_private = lattice.mlkem768_private;
      built.mlkem768_private_length = lattice.mlkem768_private_length;
      built.mlkem1024_public = lattice.mlkem1024_public;
      built.mlkem1024_public_length = lattice.mlkem1024_public_length;
      built.mlkem1024_private = lattice.mlkem1024_private;
      built.mlkem1024_private_length = lattice.mlkem1024_private_length;
      built.hqc_public = dup_bytes(hqc_public.data(), hqc_public.size());
      built.hqc_public_length = hqc_public.size();
      built.hqc_private = dup_bytes(hqc_private.data(), hqc_private.size());
      built.hqc_private_length = hqc_private.size();
      memset(&lattice, 0, sizeof(lattice));  // the ownership moved; the originals are not freed twice
      *keypair_out = built;
    } catch (...) {
      monero_pq_free_quad_keypair(&built);
      monero_pq_free_triple_keypair(&lattice);
      throw;
    }
#endif
  });
}

MONERO_EXPORT void monero_pq_free_quad_keypair(monero_pq_quad_keypair* keypair) {
  if (keypair == nullptr) return;
  if (keypair->x25519_private != nullptr) wipe(keypair->x25519_private, keypair->x25519_private_length);
  if (keypair->mlkem768_private != nullptr) wipe(keypair->mlkem768_private, keypair->mlkem768_private_length);
  if (keypair->mlkem1024_private != nullptr) wipe(keypair->mlkem1024_private, keypair->mlkem1024_private_length);
  if (keypair->hqc_private != nullptr) wipe(keypair->hqc_private, keypair->hqc_private_length);
  free(keypair->x25519_public);
  free(keypair->x25519_private);
  free(keypair->mlkem768_public);
  free(keypair->mlkem768_private);
  free(keypair->mlkem1024_public);
  free(keypair->mlkem1024_private);
  free(keypair->hqc_public);
  free(keypair->hqc_private);
  memset(keypair, 0, sizeof(*keypair));
}

}  // extern "C"
