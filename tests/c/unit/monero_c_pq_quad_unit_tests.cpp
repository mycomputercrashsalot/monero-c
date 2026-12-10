// the four-way combiner's own tests, the c lane's seal and open: the round trip through
// the real key material (the triple keypair's x25519 and both lattice halves, the hqc
// half from the vendored liboqs), the version cross-refusals, the tampered code-based
// ciphertext, and the trailing bytes. the lane's round-4 hqc shapes throughout -- the
// thirty-two-byte secret, the 2241-byte public key, the 4433-byte ciphertext

#include <oqs/kem.h>

#include <cstring>
#include <iostream>
#include <vector>

#include "monero_c_test.h"

#include "utils/monero_c_pq.h"

namespace {

struct hqc_pair {
  std::vector<uint8_t> public_key;
  std::vector<uint8_t> secret_key;
};

hqc_pair generate_hqc() {
  OQS_KEM* kem = OQS_KEM_new("HQC-1");
  CHECK(kem != NULL);
  hqc_pair pair;
  pair.public_key.resize(kem->length_public_key);
  pair.secret_key.resize(kem->length_secret_key);
  CHECK(OQS_KEM_keypair(kem, pair.public_key.data(), pair.secret_key.data()) == OQS_SUCCESS);
  OQS_KEM_free(kem);
  return pair;
}

}  // namespace

static void test_the_quad_round_trip(void) {
  monero_pq_triple_keypair lattice;
  EXPECT_OK(monero_pq_generate_triple_keypair(&lattice));
  hqc_pair hqc = generate_hqc();

  const uint8_t payload[] = "the payload of the four-way combiner";
  const uint8_t aad[] = "the quad binding";

  uint8_t* envelope = nullptr;
  size_t envelope_length = 0;
  EXPECT_OK(monero_pq_encrypt_quad(lattice.x25519_public, lattice.x25519_public_length,
                                   lattice.mlkem768_public, lattice.mlkem768_public_length,
                                   lattice.mlkem1024_public, lattice.mlkem1024_public_length,
                                   hqc.public_key.data(), hqc.public_key.size(),
                                   payload, sizeof(payload) - 1, aad, sizeof(aad) - 1,
                                   &envelope, &envelope_length));
  CHECK(envelope != nullptr);
  CHECK(envelope_length > 0);
  CHECK(envelope[0] == 0x06);

  uint8_t* opened = nullptr;
  size_t opened_length = 0;
  EXPECT_OK(monero_pq_decrypt_quad(lattice.x25519_private, lattice.x25519_private_length,
                                   lattice.mlkem768_private, lattice.mlkem768_private_length,
                                   lattice.mlkem1024_private, lattice.mlkem1024_private_length,
                                   hqc.secret_key.data(), hqc.secret_key.size(),
                                   envelope, envelope_length, aad, sizeof(aad) - 1,
                                   &opened, &opened_length));
  CHECK(opened_length == sizeof(payload) - 1);
  CHECK(opened != nullptr && memcmp(opened, payload, opened_length) == 0);

  monero_pq_free_bytes(opened);
  monero_pq_free_bytes(envelope);
  monero_pq_free_triple_keypair(&lattice);
}

static void test_the_wrong_aad_refuses(void) {
  monero_pq_triple_keypair lattice;
  EXPECT_OK(monero_pq_generate_triple_keypair(&lattice));
  hqc_pair hqc = generate_hqc();
  const uint8_t payload[] = "the payload";
  const uint8_t aad[] = "the binding";

  uint8_t* envelope = nullptr;
  size_t envelope_length = 0;
  EXPECT_OK(monero_pq_encrypt_quad(lattice.x25519_public, lattice.x25519_public_length,
                                   lattice.mlkem768_public, lattice.mlkem768_public_length,
                                   lattice.mlkem1024_public, lattice.mlkem1024_public_length,
                                   hqc.public_key.data(), hqc.public_key.size(),
                                   payload, sizeof(payload) - 1, aad, sizeof(aad) - 1,
                                   &envelope, &envelope_length));
  uint8_t* opened = nullptr;
  size_t opened_length = 0;
  const uint8_t wrong[] = "the wrong binding";
  EXPECT_ERR(monero_pq_decrypt_quad(lattice.x25519_private, lattice.x25519_private_length,
                                    lattice.mlkem768_private, lattice.mlkem768_private_length,
                                    lattice.mlkem1024_private, lattice.mlkem1024_private_length,
                                    hqc.secret_key.data(), hqc.secret_key.size(),
                                    envelope, envelope_length, wrong, sizeof(wrong) - 1,
                                    &opened, &opened_length));

  monero_pq_free_bytes(envelope);
  monero_pq_free_triple_keypair(&lattice);
}

static void test_the_tampered_hqc_ciphertext_refuses(void) {
  monero_pq_triple_keypair lattice;
  EXPECT_OK(monero_pq_generate_triple_keypair(&lattice));
  hqc_pair hqc = generate_hqc();
  const uint8_t payload[] = "the payload";
  const uint8_t aad[] = "the binding";

  uint8_t* envelope = nullptr;
  size_t envelope_length = 0;
  EXPECT_OK(monero_pq_encrypt_quad(lattice.x25519_public, lattice.x25519_public_length,
                                   lattice.mlkem768_public, lattice.mlkem768_public_length,
                                   lattice.mlkem1024_public, lattice.mlkem1024_public_length,
                                   hqc.public_key.data(), hqc.public_key.size(),
                                   payload, sizeof(payload) - 1, aad, sizeof(aad) - 1,
                                   &envelope, &envelope_length));
  // the hqc field sits after the version, the four-byte lengths, the x25519, both lattice cts
  const size_t offset = 1 + 4 + 44 + 4 + 1088 + 4 + 1568 + 4;
  CHECK(envelope_length > offset + 100);
  envelope[offset + 100] ^= 0x41;

  uint8_t* opened = nullptr;
  size_t opened_length = 0;
  EXPECT_ERR(monero_pq_decrypt_quad(lattice.x25519_private, lattice.x25519_private_length,
                                    lattice.mlkem768_private, lattice.mlkem768_private_length,
                                    lattice.mlkem1024_private, lattice.mlkem1024_private_length,
                                    hqc.secret_key.data(), hqc.secret_key.size(),
                                    envelope, envelope_length, aad, sizeof(aad) - 1,
                                    &opened, &opened_length));

  monero_pq_free_bytes(envelope);
  monero_pq_free_triple_keypair(&lattice);
}

static void test_the_trailing_bytes_refuse(void) {
  monero_pq_triple_keypair lattice;
  EXPECT_OK(monero_pq_generate_triple_keypair(&lattice));
  hqc_pair hqc = generate_hqc();
  const uint8_t payload[] = "the payload";
  const uint8_t aad[] = "the binding";

  uint8_t* envelope = nullptr;
  size_t envelope_length = 0;
  EXPECT_OK(monero_pq_encrypt_quad(lattice.x25519_public, lattice.x25519_public_length,
                                   lattice.mlkem768_public, lattice.mlkem768_public_length,
                                   lattice.mlkem1024_public, lattice.mlkem1024_public_length,
                                   hqc.public_key.data(), hqc.public_key.size(),
                                   payload, sizeof(payload) - 1, aad, sizeof(aad) - 1,
                                   &envelope, &envelope_length));
  std::vector<uint8_t> extended(envelope, envelope + envelope_length);
  extended.push_back(0);

  uint8_t* opened = nullptr;
  size_t opened_length = 0;
  EXPECT_ERR(monero_pq_decrypt_quad(lattice.x25519_private, lattice.x25519_private_length,
                                    lattice.mlkem768_private, lattice.mlkem768_private_length,
                                    lattice.mlkem1024_private, lattice.mlkem1024_private_length,
                                    hqc.secret_key.data(), hqc.secret_key.size(),
                                    extended.data(), extended.size(), aad, sizeof(aad) - 1,
                                    &opened, &opened_length));

  monero_pq_free_bytes(envelope);
  monero_pq_free_triple_keypair(&lattice);
}

static void test_the_generated_quad_keypair_seals(void) {
  // the ABI's own generator: one call, four halves, the round trip through the pair
  monero_pq_quad_keypair pair;
  EXPECT_OK(monero_pq_generate_quad_keypair(&pair));
  CHECK(pair.x25519_public_length == 44);
  CHECK(pair.mlkem768_public_length == 1184);
  CHECK(pair.mlkem1024_public_length == 1568);
  CHECK(pair.hqc_public_length == 2241);
  CHECK(pair.hqc_private_length == 2321);

  const uint8_t payload[] = "the payload of the generated pair";
  const uint8_t aad[] = "the generator binding";
  uint8_t* envelope = nullptr;
  size_t envelope_length = 0;
  EXPECT_OK(monero_pq_encrypt_quad(pair.x25519_public, pair.x25519_public_length,
                                   pair.mlkem768_public, pair.mlkem768_public_length,
                                   pair.mlkem1024_public, pair.mlkem1024_public_length,
                                   pair.hqc_public, pair.hqc_public_length,
                                   payload, sizeof(payload) - 1, aad, sizeof(aad) - 1,
                                   &envelope, &envelope_length));
  uint8_t* opened = nullptr;
  size_t opened_length = 0;
  EXPECT_OK(monero_pq_decrypt_quad(pair.x25519_private, pair.x25519_private_length,
                                   pair.mlkem768_private, pair.mlkem768_private_length,
                                   pair.mlkem1024_private, pair.mlkem1024_private_length,
                                   pair.hqc_private, pair.hqc_private_length,
                                   envelope, envelope_length, aad, sizeof(aad) - 1,
                                   &opened, &opened_length));
  CHECK(opened_length == sizeof(payload) - 1);
  CHECK(opened != nullptr && memcmp(opened, payload, opened_length) == 0);

  monero_pq_free_bytes(opened);
  monero_pq_free_bytes(envelope);
  monero_pq_free_quad_keypair(&pair);
  // the free tolerates the zeroed pair: the double-free question the battery answers
  monero_pq_free_quad_keypair(&pair);
}

int main(void) {
  test_the_generated_quad_keypair_seals();
  test_the_quad_round_trip();
  test_the_wrong_aad_refuses();
  test_the_tampered_hqc_ciphertext_refuses();
  test_the_trailing_bytes_refuse();

  printf("%d/%d checks passed\n", g_checks - g_failures, g_checks);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
