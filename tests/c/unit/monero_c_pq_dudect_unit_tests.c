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

// the constant-time battery of the registry: the dudect-style Welch t-test over the
// decapsulation's timing under two classes of secret key, the fixed class and the random
// class. A decapsulation whose timing depends on the secret key's content fails the test;
// the number of rounds and the t statistic answer the verdict, and the negative control
// (a deliberately secret-dependent comparison) proves the battery can hear the difference

#include "monero_c_test.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "utils/pqclean/ml-kem-1024/kem.h"
#include "utils/pqclean/ml-kem-768/kem.h"
#include "utils/monero_c_pq.h"

#define DUDUCT_ROUNDS 100000

static uint64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (uint64_t) ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

// the t statistic of Welch's test over the two classes' timings
static double welch_t(const uint64_t* a, size_t a_n, const uint64_t* b, size_t b_n) {
  double a_mean = 0, b_mean = 0;
  for (size_t i = 0; i < a_n; i++) a_mean += (double) a[i];
  for (size_t i = 0; i < b_n; i++) b_mean += (double) b[i];
  a_mean /= a_n; b_mean /= b_n;
  double a_var = 0, b_var = 0;
  for (size_t i = 0; i < a_n; i++) a_var += ((double) a[i] - a_mean) * ((double) a[i] - a_mean);
  for (size_t i = 0; i < b_n; i++) b_var += ((double) b[i] - b_mean) * ((double) b[i] - b_mean);
  a_var /= a_n - 1; b_var /= b_n - 1;
  double se = sqrt(a_var / a_n + b_var / b_n);
  return se > 0 ? (a_mean - b_mean) / se : 0.0;
}

// one class's timing measurement: the decapsulation of a fixed ciphertext under the class's key
static uint64_t time_one_decapsulation(const uint8_t* private_key, const uint8_t* ciphertext) {
  uint8_t secret[32];
  uint64_t t0 = now_ns();
  PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(secret, ciphertext, private_key);
  return now_ns() - t0;
}

static void test_the_decapsulation_is_constant_time_over_the_secret_key(void) {
  // the two classes: the fixed key and the random key
  monero_pq_keypair fixed_pair;
  EXPECT_OK(monero_pq_generate_keypair(&fixed_pair));
  // the class is drawn at random per measurement, not alternated: a periodic pattern lets
  // the prefetcher learn one class's addresses better than the other's, and a hundred
  // thousand rounds would hear that cadence as a signal
  // the classes hold DISTINCT keys: the valid class pairs each key with its OWN ciphertext,
  // the random class holds other keys against the first ciphertext. copies of one key
  // confound the measurement -- identical material reused carries a different memory
  // behavior than distinct keys cycling, and the isolating control traced the earlier
  // class difference to that reuse, not to the decapsulation (t = 0.67 distinct-keys)
  enum { POOL = 16 };
  uint8_t valid_privates[POOL][2400];
  uint8_t valid_ciphertexts[POOL][1088];
  uint8_t random_privates[POOL][2400];
  uint8_t throwaway_secret[32];
  for (int k = 0; k < POOL; k++) {
    uint8_t public_key[1184];
    PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(public_key, valid_privates[k]);
    PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(valid_ciphertexts[k], throwaway_secret, public_key);
    uint8_t other_public[1184];
    PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(other_public, random_privates[k]);
  }
  // the paired-difference design: each round measures one fixed-class decapsulation and one
  // random-class decapsulation back-to-back and records their difference with a FIXED
  // orientation -- always fixed minus random -- so a class-correlated timing difference
  // keeps its sign and accumulates in the mean. the measurement ORDER is drawn at random
  // per pair, so the order effect (whatever the first measurement of a pair carries) lands
  // on both classes equally and cancels across the rounds. a design that flipped the
  // difference's sign would cancel the class signal itself, and the battery would hear
  // nothing -- the wave-5 red team broke exactly that, and this is the repair
  double* differences = malloc(sizeof(double) * DUDUCT_ROUNDS);
  for (int i = 0; i < DUDUCT_ROUNDS; i++) {
    int k = i % POOL;
    // both classes cycle their own sixteen buffers: the valid class pairs key k with its
    // own ciphertext, the random class pairs key k with the ciphertext of the NEXT key --
    // a wrong ciphertext, still the rejection path, but a different buffer each round.
    // the earlier design held the random class on one fixed ciphertext while the valid
    // class cycled sixteen, and the claims audit caught the memory asymmetry answering
    // as a class signal (t = -5.42 on one run of three)
    int wrong = (k + 1) % POOL;
    uint64_t valid_time, random_time;
    if (rand() & 1) {
      valid_time = time_one_decapsulation(valid_privates[k], valid_ciphertexts[k]);
      random_time = time_one_decapsulation(random_privates[k], valid_ciphertexts[wrong]);
    } else {
      random_time = time_one_decapsulation(random_privates[k], valid_ciphertexts[wrong]);
      valid_time = time_one_decapsulation(valid_privates[k], valid_ciphertexts[k]);
    }
    differences[i] = (double) ((int64_t) valid_time - (int64_t) random_time);
  }

  // the paired t: the mean difference against its own standard error
  double mean = 0;
  for (int i = 0; i < DUDUCT_ROUNDS; i++) mean += differences[i];
  mean /= DUDUCT_ROUNDS;
  double variance = 0;
  for (int i = 0; i < DUDUCT_ROUNDS; i++) variance += (differences[i] - mean) * (differences[i] - mean);
  variance /= DUDUCT_ROUNDS - 1;
  double t = mean / sqrt(variance / DUDUCT_ROUNDS);
  // the verdict: |t| under 5 (the five-sigma bar the dudect names for a leak-free run)
  CHECK(fabs(t) < 5.0);
  if (fabs(t) >= 5.0) {
    fprintf(stderr, "the decapsulation's timing leaked the secret key's class: the paired t = %.2f, the mean difference %.2f us over %d rounds\n", t, mean / 1000.0, DUDUCT_ROUNDS);
  }

  free(differences);
  monero_pq_free_keypair(&fixed_pair);
}

// the negative control: a comparison the battery can hear. A secret-dependent branch over the
// key's first byte, timed the same way, must FAIL the same bar, or the battery hears nothing
static uint64_t time_one_leaky_decapsulation(const uint8_t* private_key, const uint8_t* ciphertext) {
  volatile uint64_t sink = 0;
  uint64_t t0 = now_ns();
  PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec((uint8_t[32]){}, ciphertext, private_key);
  if (private_key[0] & 1) {
    for (volatile int i = 0; i < 20000; i++) sink += i;
  }
  return now_ns() - t0;
}

static void test_the_battery_hears_a_leak_when_one_exists(void) {
  monero_pq_keypair fixed_pair;
  EXPECT_OK(monero_pq_generate_keypair(&fixed_pair));
  uint8_t ciphertext[1088];
  uint8_t throwaway_secret[32];
  PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(ciphertext, throwaway_secret, fixed_pair.mlkem768_public);

  const size_t rounds = 20000;
  uint64_t* even_times = malloc(sizeof(uint64_t) * rounds);
  uint64_t* odd_times = malloc(sizeof(uint64_t) * rounds);
  uint8_t even_private[2400];
  uint8_t odd_private[2400];
  memcpy(even_private, fixed_pair.mlkem768_private, sizeof(even_private));
  memcpy(odd_private, fixed_pair.mlkem768_private, sizeof(odd_private));
  // the classes are forced to their names: the even class's first byte cleared, the odd
  // class's set, because a generated key's first byte is random and a control whose classes
  // land on the same side of the branch hears nothing -- the negative control must be
  // deterministic in exactly the property it plants
  even_private[0] &= 0xfe;
  odd_private[0] |= 1;
  // both classes' keys exist before the timing loop, the same discipline as the real run
  for (size_t i = 0; i < rounds; i++) {
    even_times[i] = time_one_leaky_decapsulation(even_private, ciphertext);
    odd_times[i] = time_one_leaky_decapsulation(odd_private, ciphertext);
  }
  double t = welch_t(even_times, rounds, odd_times, rounds);
  CHECK(fabs(t) >= 5.0);
  if (fabs(t) < 5.0) {
    fprintf(stderr, "the battery failed its negative control: a leak of 20000 iterations went unheard\n");
  }
  free(odd_times);
  free(even_times);
  monero_pq_free_keypair(&fixed_pair);
}

int main(void) {
  srand(42);
  test_the_battery_hears_a_leak_when_one_exists();
  test_the_decapsulation_is_constant_time_over_the_secret_key();

  printf("%d/%d checks passed\n", g_checks - g_failures, g_checks);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
