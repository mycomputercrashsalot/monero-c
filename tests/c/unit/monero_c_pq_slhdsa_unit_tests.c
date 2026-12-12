// the second SLH-DSA verification, the corpus's named single-implementation weakness
// closed: the twenty attestation vectors verify through the vendored liboqs's own
// implementation (the pure sha2-128s parameter set), not only bouncy castle's. the two
// implementations share no code; their agreement over the same vectors is the
// cross-verification the attestation's caveat asked for

#include <oqs/sig.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "monero_c_test.h"

static uint8_t* hex_to_bytes(const char* hex, size_t* length) {
  *length = strlen(hex) / 2;
  uint8_t* out = malloc(*length);
  for (size_t i = 0; i < *length; i++) {
    unsigned int byte;
    sscanf(hex + i * 2, "%2x", &byte);
    out[i] = (uint8_t)byte;
  }
  return out;
}

// the one hex field of the json, read without a library: the vectors are flat
static char* hex_field(const char* json, const char* field, size_t* length) {
  char needle[128];
  snprintf(needle, sizeof(needle), "\"%s\": \"", field);
  const char* at = strstr(json, needle);
  CHECK(at != NULL);
  at += strlen(needle);
  const char* end = strchr(at, '"');
  CHECK(end != NULL);
  *length = end - at;
  char* out = malloc(*length + 1);
  memcpy(out, at, *length);
  out[*length] = 0;
  return out;
}

static char* read_file(const char* path) {
  FILE* handle = fopen(path, "rb");
  if (handle == NULL) return NULL;
  fseek(handle, 0, SEEK_END);
  long size = ftell(handle);
  fseek(handle, 0, SEEK_SET);
  char* out = malloc(size + 1);
  fread(out, 1, size, handle);
  out[size] = 0;
  fclose(handle);
  return out;
}

static void test_the_attestation_vectors_verify_through_liboqs(void) {
  OQS_SIG* sig = OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_sha2_128s);
  CHECK(sig != NULL);

  const char* vectors_dir = getenv("MONERO_PQ_VECTORS_DIR");
  const char* candidates[] = {vectors_dir ? vectors_dir : MONERO_PQ_VECTORS_DIR_BAKED,
                              MONERO_PQ_VECTORS_DIR_BAKED, "../vectors", "vectors"};
  const char* dir = NULL;
  for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
    char probe[512];
    snprintf(probe, sizeof(probe), "%s/slh-dsa-sha2-128s-count-0000.json", candidates[i]);
    if (read_file(probe) != NULL) {
      dir = candidates[i];
      break;
    }
  }
  CHECK(dir != NULL);

  int verified = 0;
  for (int count = 0; count < 20; count++) {
    char path[512];
    snprintf(path, sizeof(path), "%s/slh-dsa-sha2-128s-count-%04d.json", dir, count);
    char* json = read_file(path);
    CHECK(json != NULL);

    size_t message_hex_length, public_hex_length, signature_hex_length;
    char* message_hex = hex_field(json, "message", &message_hex_length);
    char* public_hex = hex_field(json, "publicKey", &public_hex_length);
    char* signature_hex = hex_field(json, "signature", &signature_hex_length);
    // the expected fields live under the expected object; the hex_field search finds them
    // by name anywhere in the flat file
    size_t message_length, public_length, signature_length;
    uint8_t* message = hex_to_bytes(message_hex, &message_length);
    uint8_t* public = hex_to_bytes(public_hex, &public_length);
    uint8_t* signature = hex_to_bytes(signature_hex, &signature_length);

    CHECK(public_length == (size_t)sig->length_public_key);
    CHECK(signature_length == (size_t)sig->length_signature);
    CHECK(OQS_SIG_verify(sig, message, message_length, signature, signature_length, public) == OQS_SUCCESS);
    verified++;

    free(message);
    free(public);
    free(signature);
    free(message_hex);
    free(public_hex);
    free(signature_hex);
    free(json);
  }
  CHECK(verified == 20);
  OQS_SIG_free(sig);
}

int main(void) {
  test_the_attestation_vectors_verify_through_liboqs();
  printf("%d/%d checks passed\n", g_checks - g_failures, g_checks);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
