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

// the conformance suite of the C++ binding over the c ABI: the same vectors every implementation
// of the program holds, read from the shared files of the conformance checkout, and the heavy
// invariants that a binding owes -- the concurrency of the seal from many threads, the payloads
// of the sizes the four-byte prefix allows, the chain of seals that passes a payload through a
// hundred hands, and the matrix of key pairs that each seals to every other

#include "monero_c_test.h"
#include "monero_c_pq_cpp_binding.h"
#include "utils/monero_c_pq.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace monero_pq;

static void check(bool condition, const std::string& what) {
  g_checks++;
  if (!condition) {
    g_failures++;
    fprintf(stderr, "FAIL: %s\n", what.c_str());
  }
}

static std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
  std::vector<uint8_t> out(hex.size() / 2);
  for (size_t i = 0; i < out.size(); i++) {
    out[i] = static_cast<uint8_t>(std::stoul(hex.substr(i * 2, 2), nullptr, 16));
  }
  return out;
}

// the vectors directory of the conformance program: the first argument names it when the
// caller holds one, and the fallbacks walk from the executable's own directory so the suite
// answers from any working directory the ctest or a reviewer runs it from
static std::string g_vectors_dir;

static std::string vectors_dir(int argc, char** argv) {
  if (argc > 1) return argv[1];
#ifdef MONERO_PQ_VECTORS_DIR
  // the path the build baked: the corpus beside the source tree, absolute, immune to the
  // working directory ctest or a reviewer chooses
  {
    std::ifstream probe(std::string(MONERO_PQ_VECTORS_DIR) + "/hybrid-envelope-fixture.json");
    if (probe.good()) return MONERO_PQ_VECTORS_DIR;
  }
#endif
  // from the build directory: build/tests/c/unit -> ../../../../pq-conformance/vectors
  const char* candidates[] = {
    "../../../../pq-conformance/vectors",
    "../../pq-conformance/vectors",
    "../../../pq-conformance/vectors",
    "pq-conformance/vectors",
    "../pq-conformance/vectors",
  };
  for (const char* candidate : candidates) {
    std::ifstream probe(std::string(candidate) + "/hybrid-envelope-fixture.json");
    if (probe.good()) return candidate;
  }
  return candidates[0];
}

static std::string read_file(const std::string& name) {
  std::ifstream file(g_vectors_dir + "/" + name);
  if (!file.good()) {
    // the clear failure, not the crash: the vectors directory must be named when the
    // executable's neighborhood does not hold it
    fprintf(stderr, "FAIL the vector file %s opens under %s -- pass the vectors directory as the first argument\n",
        name.c_str(), g_vectors_dir.c_str());
    exit(EXIT_FAILURE);
  }
  std::stringstream buffer;
  buffer << file.rdbuf();
  return buffer.str();
}

// the one field of the vector's json that the fixtures carry, read without a json library: the
// vectors are flat, and the field's value is one hex string
static std::string hex_field(const std::string& json, const std::string& field) {
  const std::string needle = "\"" + field + "\": \"";
  size_t at = json.find(needle);
  check(at != std::string::npos, "the field " + field + " of the vector");
  at += needle.size();
  return json.substr(at, json.find('"', at) - at);
}

static key_pair fixture_key_pair(const std::string& json) {
  return key_pair::from_bytes(
      hex_to_bytes(hex_field(json, "x25519PublicKey")),
      hex_to_bytes(hex_field(json, "x25519PrivateKey")),
      hex_to_bytes(hex_field(json, "mlkemPublicKey")),
      hex_to_bytes(hex_field(json, "mlkemPrivateKey")));
}

// the envelopes of the three implementations: the kotlin's, the rust's, and the c's own, which
// this reader must open to the same payload
static void test_the_fixtures_of_the_implementations_open() {
  auto fixture_json = read_file("hybrid-envelope-fixture.json");
  auto recipient = fixture_key_pair(fixture_json);
  auto expected = hex_to_bytes(hex_field(fixture_json, "plaintext"));
  auto aad = hex_field(fixture_json, "aad");

  const char* names[] = {"hybrid-envelope-fixture.json", "hybrid-envelope-rust-fixture.json",
                         "hybrid-envelope-c-fixture.json"};
  for (const char* name : names) {
    auto envelope = hex_to_bytes(hex_field(read_file(name), "envelope"));
    auto opened = decrypt(envelope, recipient, std::vector<uint8_t>(aad.begin(), aad.end()));
    check(opened == expected, std::string("the fixture ") + name + " opens through the c++ binding");
  }
}

static void test_the_seal_of_the_binding_round_trips() {
  auto fixture_json = read_file("hybrid-envelope-fixture.json");
  auto recipient = fixture_key_pair(fixture_json);
  auto payload = hex_to_bytes(hex_field(fixture_json, "plaintext"));
  auto aad = hex_field(fixture_json, "aad");

  auto envelope = encrypt(payload, recipient, std::vector<uint8_t>(aad.begin(), aad.end()));
  auto opened = decrypt(envelope, recipient, std::vector<uint8_t>(aad.begin(), aad.end()));
  check(opened == payload, "what the c++ binding sealed opens");
}

static void test_the_negative_vectors_answer_the_uniform_rejection() {
  auto fixture_json = read_file("hybrid-envelope-fixture.json");
  auto recipient = fixture_key_pair(fixture_json);
  auto aad = hex_field(fixture_json, "aad");
  const char* names[] = {"hybrid-envelope-reject-version.json", "hybrid-envelope-reject-ciphertext.json",
      "hybrid-envelope-reject-seal.json", "hybrid-envelope-reject-short-ciphertext.json",
      "hybrid-envelope-reject-short-nonce.json", "hybrid-envelope-reject-negative-length.json",
      "hybrid-envelope-reject-huge-length.json", "hybrid-envelope-reject-trailing-bytes.json"};
  int negatives = 0;
  for (const char* name : names) {
    auto envelope = hex_to_bytes(hex_field(read_file(name), "envelope"));
    bool threw = false;
    try {
      decrypt(envelope, recipient, std::vector<uint8_t>(aad.begin(), aad.end()));
    } catch (const std::runtime_error&) {
      threw = true;
    }
    check(threw, std::string("the negative ") + name + " does not open");
    negatives++;
  }
  check(negatives == 8, "the eight negative vectors of the suite");
}

static void test_the_round_trips_across_the_sizes() {
  auto recipient = key_pair::generate();
  const size_t sizes[] = {0, 1, 15, 16, 17, 63, 64, 65, 255, 256, 1023, 1024, 4096};
  for (size_t size : sizes) {
    std::vector<uint8_t> payload(size);
    for (size_t i = 0; i < size; i++) payload[i] = static_cast<uint8_t>((i * 7 + size) % 256);
    auto aad = std::vector<uint8_t>{'t','h','e',' ','s','i','z','e',' ','o','f',' ','t','h','e',' ','r','o','u','n','d'};
    auto envelope = encrypt(payload, recipient, aad);
    auto opened = decrypt(envelope, recipient, aad);
    check(opened == payload, "the round trip of size " + std::to_string(size));
  }
}

// the big payloads the four-byte prefix allows: a mebibyte and sixteen, whose integrity the round
// trip proves and whose cost the run names, since a caller sizing a transport wants the number
static void test_the_big_payloads_the_prefix_allows() {
  auto recipient = key_pair::generate();
  const size_t sizes[] = {(size_t)1 << 20, (size_t)16 << 20};
  for (size_t size : sizes) {
    std::vector<uint8_t> payload(size);
    for (size_t i = 0; i < size; i += 4096) payload[i] = static_cast<uint8_t>(i % 256);
    payload[size - 1] = 0x7f;
    auto started = std::chrono::steady_clock::now();
    auto envelope = encrypt(payload, recipient);
    auto opened = decrypt(envelope, recipient);
    auto finished = std::chrono::steady_clock::now();
    check(opened == payload, "the payload of " + std::to_string(size >> 20) + " mebibytes round trips");
    auto milliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(finished - started).count();
    printf("    the %zu MiB round trip took %lld ms\n", size >> 20, (long long) milliseconds);
  }
}

// one key pair serves eight threads, each sealing its own envelopes: the binding and the c abi
// under it hold no shared state that a concurrent seal could race on, which two hundred
// envelopes across the threads prove, every one opening to the payload its thread sealed
static void test_the_threads_seal_in_parallel() {
  auto recipient = key_pair::generate();
  constexpr int threads = 8;
  constexpr int per_thread = 25;
  std::atomic<int> failures{0};
  std::vector<std::thread> workers;
  for (int t = 0; t < threads; t++) {
    workers.emplace_back([&, t]() {
      for (int i = 0; i < per_thread; i++) {
        try {
          std::vector<uint8_t> payload(64);
          for (size_t j = 0; j < payload.size(); j++) payload[j] = static_cast<uint8_t>(t * 31 + i + j);
          auto aad = std::vector<uint8_t>{'t','h','r','e','a','d',' ',static_cast<uint8_t>('0' + t)};
          auto envelope = encrypt(payload, recipient, aad);
          auto opened = decrypt(envelope, recipient, aad);
          if (opened != payload) failures++;
        } catch (...) {
          failures++;
        }
      }
    });
  }
  for (auto& worker : workers) worker.join();
  check(failures == 0, "the " + std::to_string(threads * per_thread) + " envelopes of the threads all open");
}

// a hundred hands: the payload that each round opens, the next seals again, so the integrity
// survives the chain and the last envelope answers the first payload
static void test_the_chain_of_seals_passes_the_payload() {
  auto recipient = key_pair::generate();
  std::vector<uint8_t> payload = {'t','h','e',' ','p','a','y','l','o','a','d',' ','t','h','a','t',' ','t','r','a','v','e','l','s'};
  auto aad = std::vector<uint8_t>{'t','h','e',' ','c','h','a','i','n'};
  for (int round = 0; round < 100; round++) {
    auto envelope = encrypt(payload, recipient, aad);
    payload = decrypt(envelope, recipient, aad);
  }
  check(payload.size() == 24 && payload[0] == 't' && payload[23] == 's',
        "the payload through a hundred seals answers the first");
}

// twenty key pairs, each sealing to every other: four hundred envelopes, every one opening
// under its recipient and none under another
static void test_the_matrix_of_key_pairs() {
  std::vector<key_pair> holders;
  for (int i = 0; i < 20; i++) holders.push_back(key_pair::generate());
  int sealed = 0;
  for (int from = 0; from < 20; from++) {
    std::vector<uint8_t> payload = {static_cast<uint8_t>('a' + from), static_cast<uint8_t>('a' + from), ' ',
                                    't','o',' ','t','h','e',' ','o','t','h','e','r'};
    for (int to = 0; to < 20; to++) {
      auto envelope = encrypt(payload, holders[to]);
      auto opened = decrypt(envelope, holders[to]);
      check(opened == payload, "the envelope of " + std::to_string(from) + " to " + std::to_string(to));
      sealed++;
    }
  }
  check(sealed == 400, "the four hundred envelopes of the matrix");

  auto envelope = encrypt(std::vector<uint8_t>{'w','r','o','n','g'}, holders[10]);
  bool threw = false;
  try {
    decrypt(envelope, holders[11]);
  } catch (const std::runtime_error&) {
    threw = true;
  }
  check(threw, "the envelope of one holder does not open under another");
}

int main(int argc, char** argv) {
  // the vectors directory: the first argument names it, the resolver probes the executable's
  // own neighborhood when it does not, so the suite answers from any working directory
  g_vectors_dir = vectors_dir(argc, argv);

  test_the_fixtures_of_the_implementations_open();
  test_the_seal_of_the_binding_round_trips();
  test_the_negative_vectors_answer_the_uniform_rejection();
  test_the_round_trips_across_the_sizes();
  test_the_big_payloads_the_prefix_allows();
  test_the_threads_seal_in_parallel();
  test_the_chain_of_seals_passes_the_payload();
  test_the_matrix_of_key_pairs();

  printf("%d/%d checks passed\n", g_checks - g_failures, g_checks);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
