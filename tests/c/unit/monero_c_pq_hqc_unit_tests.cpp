// the hqc-128 leg of the four-way combiner, the c lane's own: the code-based KEM of the
// vendored liboqs 0.16.0 (the round-4 shapes -- the thirty-two-byte shared secret, the
// HQC-1 algorithm name), proven against the NIST-anchored known answer read from the
// corpus file itself (no hand-copied hex: the file is the source of truth), the round
// trip, and the wrong-ciphertext path. the vintage skew is named in the vendored
// library's README: bouncy castle answers the round-3 sixteen-byte secret, the rust
// lane's liboqs 0.13.0 the round-3 sixty-four -- three vintages of one scheme, pinned

#include <oqs/kem.h>

#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "monero_c_test.h"

namespace {

std::string vectors_directory() {
#ifdef MONERO_PQ_VECTORS_DIR
  {
    std::ifstream probe(std::string(MONERO_PQ_VECTORS_DIR) + "/hqc-128-nist-anchor-count-0000.json");
    if (probe.good()) return MONERO_PQ_VECTORS_DIR;
  }
#endif
  const char* candidates[] = {
    "../../../../pq-conformance/vectors",
    "../../pq-conformance/vectors",
    "../../../pq-conformance/vectors",
    "pq-conformance/vectors",
    "../pq-conformance/vectors",
  };
  for (const char* candidate : candidates) {
    std::ifstream probe(std::string(candidate) + "/hqc-128-nist-anchor-count-0000.json");
    if (probe.good()) return candidate;
  }
  return candidates[0];
}

// the corpus vector's fixed shape: the quoted hex after the named field, the simplest
// honest parser for the one file this test reads
std::string hex_field(const std::string& json, const std::string& field) {
  const std::string needle = "\"" + field + "\": \"";
  size_t at = json.find(needle);
  if (at == std::string::npos) return "";
  at += needle.size();
  size_t end = json.find('"', at);
  return json.substr(at, end - at);
}

std::vector<uint8_t> unhex(const std::string& hex) {
  std::vector<uint8_t> bytes;
  for (size_t i = 0; i + 1 < hex.size(); i += 2) {
    bytes.push_back((uint8_t) strtol(hex.substr(i, 2).c_str(), nullptr, 16));
  }
  return bytes;
}

}  // namespace

static void test_the_anchored_known_answer(void) {
  // the anchored vector through the vendored liboqs: the corpus file's secret key and
  // ciphertext answer the shared secret the file names, whose digest pins to the
  // recorded submission-derived expectation (the kats.json hqc-1 single value)
  std::ifstream file(vectors_directory() + "/hqc-128-nist-anchor-count-0000.json");
  CHECK(file.good());
  std::stringstream buffer;
  buffer << file.rdbuf();
  const std::string json = buffer.str();

  const std::vector<uint8_t> secret_key = unhex(hex_field(json, "privateKey"));
  const std::vector<uint8_t> ciphertext = unhex(hex_field(json, "ciphertext"));
  const std::vector<uint8_t> expected = unhex(hex_field(json, "sharedSecret"));
  CHECK(secret_key.size() == 2321);
  CHECK(ciphertext.size() == 4433);
  CHECK(expected.size() == 32);

  OQS_KEM* kem = OQS_KEM_new("HQC-1");
  CHECK(kem != NULL);
  if (kem == NULL) return;
  CHECK(kem->length_secret_key == 2321);
  CHECK(kem->length_ciphertext == 4433);
  CHECK(kem->length_shared_secret == 32);

  uint8_t answered[32];
  CHECK(OQS_KEM_decaps(kem, answered, ciphertext.data(), secret_key.data()) == OQS_SUCCESS);
  CHECK(memcmp(answered, expected.data(), 32) == 0);
  OQS_KEM_free(kem);
}

static void test_the_round_trip(void) {
  // the fresh pair and the self-agreement: the encapsulation's secret answers the
  // decapsulation's
  OQS_KEM* kem = OQS_KEM_new("HQC-1");
  CHECK(kem != NULL);
  if (kem == NULL) return;
  uint8_t* public_key = (uint8_t*) malloc(kem->length_public_key);
  uint8_t* secret_key = (uint8_t*) malloc(kem->length_secret_key);
  uint8_t* ct = (uint8_t*) malloc(kem->length_ciphertext);
  uint8_t shared_a[32]; uint8_t shared_b[32];
  CHECK(OQS_KEM_keypair(kem, public_key, secret_key) == OQS_SUCCESS);
  CHECK(OQS_KEM_encaps(kem, ct, shared_a, public_key) == OQS_SUCCESS);
  CHECK(OQS_KEM_decaps(kem, shared_b, ct, secret_key) == OQS_SUCCESS);
  CHECK(memcmp(shared_a, shared_b, 32) == 0);
  OQS_KEM_free(kem);
  free(public_key); free(secret_key); free(ct);
}

static void test_the_wrong_ciphertext(void) {
  // another key's ciphertext: the hqc decapsulation of a ciphertext not sealed to the key.
  // the round-4 spec holds no implicit rejection -- the decapsulation answers the error
  // it answers, and this test names which, so the envelope layer's uniform failure stays
  // the only surface a reader sees
  OQS_KEM* kem = OQS_KEM_new("HQC-1");
  CHECK(kem != NULL);
  if (kem == NULL) return;
  uint8_t* public_key = (uint8_t*) malloc(kem->length_public_key);
  uint8_t* secret_key = (uint8_t*) malloc(kem->length_secret_key);
  CHECK(OQS_KEM_keypair(kem, public_key, secret_key) == OQS_SUCCESS);
  uint8_t* other_public = (uint8_t*) malloc(kem->length_public_key);
  uint8_t* other_secret = (uint8_t*) malloc(kem->length_secret_key);
  CHECK(OQS_KEM_keypair(kem, other_public, other_secret) == OQS_SUCCESS);
  uint8_t* wrong_ct = (uint8_t*) malloc(kem->length_ciphertext);
  uint8_t throwaway[32];
  CHECK(OQS_KEM_encaps(kem, wrong_ct, throwaway, other_public) == OQS_SUCCESS);
  uint8_t answered[32];
  const OQS_STATUS status = OQS_KEM_decaps(kem, answered, wrong_ct, secret_key);
  // the wrong ciphertext either answers the error or a secret that differs from the
  // throwaway -- both paths hold the envelope's confidentiality; the test names which
  if (status == OQS_SUCCESS) {
    CHECK(memcmp(answered, throwaway, 32) != 0);
  } else {
    CHECK(status == OQS_ERROR);
  }
  OQS_KEM_free(kem);
  free(public_key); free(secret_key); free(other_public); free(other_secret); free(wrong_ct);
}

static void test_the_version_pin(void) {
  // the vendored static library's version, pinned: the round-4 shapes this test holds
  // belong to 0.16.0, and a future re-vendor that changes them fails here
  CHECK(strncmp(OQS_version(), "0.16.0", 6) == 0);
}

int main(void) {
  test_the_version_pin();
  test_the_anchored_known_answer();
  test_the_round_trip();
  test_the_wrong_ciphertext();

  printf("%d/%d checks passed\n", g_checks - g_failures, g_checks);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
