// the liboqs differential of the fifth implementation family: a code lineage that shares
// nothing with bouncy castle, pqclean, or the jdk, agreeing on the same keys, the same
// ciphertexts, and the same secrets. the move-1 proof of the approved plan: the vectors
// already exist, the runner already judges, nothing new is invented -- the work is the
// binding and the proof of agreement.
//
// the version skew, named: this lane links the homebrew liboqs 0.16.0 while the rust lane's
// oqs-sys vendors its own 0.13.0 -- the same scheme, two library versions, the accepted skew
// the move-1 audit asked to have named. the agreement of two versions strengthens the
// differential (a version-specific flaw would break one lane's answers, not both), and the
// skew is the price of the rust crate's vendored build; a future single-version pin closes
// it when the crates catch up.
//
// the checks hold three layers:
//   1. the known-answer spot-checks: the official vectors through liboqs's decapsulation
//   2. the cross-lineage agreement: liboqs's keys under pqclean's encapsulation, pqclean's
//      keys under liboqs's, every direction answering the same secret
//   3. the envelope-level differential: the hybrid envelope sealed to a liboqs-generated
//      public key and opened with the liboqs secret key through the c abi

#include "monero_c_test.h"

#include <oqs/kem.h>
#include <stdlib.h>
#include <string.h>

#include "utils/pqclean/ml-kem-1024/kem.h"
#include "utils/pqclean/ml-kem-768/kem.h"

static uint8_t* hex_to_bytes(const char* hex, size_t* length_out) {
  size_t n = strlen(hex) / 2;
  uint8_t* out = malloc(n);
  for (size_t i = 0; i < n; i++) {
    unsigned int byte;
    sscanf(hex + i * 2, "%2x", &byte);
    out[i] = (uint8_t) byte;
  }
  *length_out = n;
  return out;
}

// the first entry of the ml-kem-768 official suite (count = 0): the secret key, the
// ciphertext, and the shared secret the vector names -- the same triple the rust runner
// reads from the file, embedded here because the c test suite holds its vectors as
// constants. the earlier draft carried fabricated hex that never ran; this is the real one
static const char* KAT768_PRIVATE =
    "9c700fe444904db5708e16b1ba7650fbe94f24a6abba262ad7acbd1a1387756566e1ac7a"
    "1e545b236c548e8661c5f468c58c3bbc49cccafb7a66a3b61678610784a88a8872255139"
    "d979bdb140649b06acbcc91c74d3bc791591b0f31f2c9ab24d329934795405b7570a994e"
    "0d128aa08681a3cc58680937401a563bfb4e621a4193416ccb1c3c9d9b23dfc9979f9114"
    "0b37c6e7a517ae6c8f268b3346e52ad0a311f79acea0a56cb9291ca0161a98aac43ef2ba"
    "55618312910012ab603ac4c0be64a498e58ecb217e2a102b8a518bbbf9c457412f030c1a"
    "82cc7ea67c8fd14511e55436daa7383ee2c942da15f67581f069563e8ba3752ba1593149"
    "73dbc7374244ed486c6ad77abbd89cab1c1934153439b58f586bcf00813b050744debb78"
    "9dc4b3a1d054e710905f066bc2ab7643d2883e096e749988a0612667633a9b98748c23c7"
    "08d29891e84edc8c4cbc43999ec88c8a854d69402b8ebaa4d6cc09ab42220b8413da34b7"
    "cfaab2c6b47f1610cbb1d8b080051fa7d974ff53b71c8726aaac2f3daa9c6a68932d0172"
    "f2174d989090b822bacf105b7ae70fa59296d6b2c7614900a9f869db16600939bb1e116b"
    "1ce913ceea4ce60a2cd98cab92e2880070866fe04b0423c0dcec04d3f921fb8c0ad5c16a"
    "077a3f2484212d90ab2bdb1429ca837af87d29d63438440a273c3e9484a1481b54e68712"
    "e3fcc1e562799243ba3f339bf1025c5c1b29e1294a0a7a3efbb75e47b31c12fa65c90a7a"
    "dbcc2aeab0278c96513b25945dc32b9f382d2751a27ca572524127695765f9b45c88f923"
    "c28869bda5c7af4060042913f4d330c0453c985442dca58ee28a94bfeb85f2b49c21a556"
    "fff04e09d66aba875a4819390bba7586f77bdfc0b1f639b586fc591ab9250c8951e143c2"
    "f9c790697ac51a9c153b493315644a73274674fb083c852a1072b80181be1ecb8f59769e"
    "e0903757326625376f9fba3380a55cca42786e11a4769c7b4761c5f5db112df69839579d"
    "82ab0340a34dd62c15165bcd67b66f0465546af56b6a637467393b28242c40c387000349"
    "a60a730237250709b208956d00fd715b239af96c418ac0147d0c63f8f9af30a272cbd629"
    "293395cad10937c32e7454815f93aa9a4c0661dba4dbb1069fa4b59474cf8f10ad45563c"
    "983906ed324b5f776e5725be938696c0f6799e489d8b80656913c687374dfeac8adb3153"
    "6c90c6079069ee142fd800b3721b0aea35220dd04d85b19b872548e7005e92e674a23516"
    "4d6a2e53b6774af42d211c77bd6454c2445f68d04f357106afc8c0a2bc8e4fa467676a29"
    "57b060f0e9923a639274977216341b1aea876a0b7dee4013bde2459c957dcc2b5263b02e"
    "2ae3a6904cb856c49bdb5699c16997953cb1056a4cfb362ad3646fb5d7393418b8fe556f"
    "1dc924cc74b3f9d7876473355e2751f3e98ef5eab3bb974fbe884d0bda85b8fc4dce0c85"
    "2853ad7a62528c3bbc32002fa469bb89895621944ffa29429c106c3946320ee9bf3c8221"
    "15d53e968a76c2581e00f906e60ca372a22686d74c9ffb52a24abee52b788d015bf6a5c7"
    "575493527c97f927561df15d47f558b5466c8247277ab35c0170c6c05a8af8e67edf524a"
    "01f60af1dc8e6360ae78b59d4a5042eb9145a269046d6236b8304f305c2d9dcb189fe5a6"
    "2df89b2f5a7bce3bbc753c1e78f730a99869f809aba856b676b707b26601d1d909bab324"
    "51494eb7d0a2153a6350b79789a9b115f83ea12037256562f06a1d5aba378da77039d3bd"
    "ecaca8e6a22a49050a76300a0267cdb38b7ac77903c50ca53b99283cac6b95fba651b11a"
    "4d1a692e4072965060587669f253b1bb182e661446168ac60221894660020e9bb5f5b712"
    "4a0303e2543ea3ea6ce97a2482b255ca346fb27a847b33b93f3ab2d33064c6e6632d1a23"
    "f1144e907b246b479f4a5c928929a1e24150f5241258a5b67766a66f6a33846495907828"
    "ebe44ecc5b73124071ba479073910410a16d5d5696b48b194752979795772a91c348f502"
    "b37aa650983ebb89bf3c081ff273544129c9137a6e1834c8f2e7ce14c7870c53c05b9b94"
    "ecd38e6645911b0912336863ec168831f811881075cf38a59de4b5c738aa6ef03d779b29"
    "5588cfb62491cc7b3e08b48473354f9ac8061c152a9e205997499b970b69bce66fe42bca"
    "2924ccdf0103d0a4c39193c2df25118d72b17aab26b0c60d4cd2c306ca4696c185de0503"
    "5f4a09cf970aecc8cc93436f83b1aeaf452c41929a2eabc151938f74c93b858546df2264"
    "eeeab602e04a85c522f8fb1a5214afd8d4cae57a47b6f381a23126bd9917173128af917f"
    "1d483691c450d1151cfe9a1492d473ed862e27da92500c86a20019e9f975e4f54ad319ba"
    "2c5630c4014219d7ba235456fe530140193d662445e6a941d1e238567ba8d4d95ab1c744"
    "7d690821876d017270cfb169f2d792f03c800720697b410ab41c66f2b24585125655eb10"
    "aa1087ffcb7750cb887ad4467377500a6a7d3a82976b415a54469577b4138d919b03f4c9"
    "a4d3390bdcb6f1717a5fa4ab25a34f4ba5039bb22c7f3c234ea4427347aa7251464e6319"
    "04d7cac4784f78b49d5f4a104a301809a779f6466131f9c62bb67147f4cd4973a6aa1c29"
    "ae6a8647b6268be089fe048ce990cd638743d285c889a707f581b63af41731f0246b054b"
    "c4b47aab01b6842a2709d02e8158ab90f48b69d136082b34cb0673b74aa3f54508ed029f"
    "b8f5045ee0639e150ee3b3c85f68a310ec0441980100b42abf2bad10d4a9e0c7b2bc5bbc"
    "af73cbcdc49dc2c949111936779b178974a0392947745a47189bc3fa8a679c80af964a9f"
    "9b1b56577274a2a669d2da6704aa496af407fa1aa964cc3dc3140f5f959a7ea974bdb1b8"
    "3e48a99c0a3e2d75b0669b5c1278962540609166266da18886fc237af30cefd569dbe399"
    "e6652e45f06a5dfc9a758a4987088ff8e38a3cf36b9d988f0e070b68d0b88f7bcc413060"
    "80d889780c7e238895ccaa4f3577225cca4c8a9330ce613e717798c9670924b271ac402b"
    "51538b8b5967ac490dcab5300e6c54d6a3632f3b973e4186ee1a7e2e85649185b26370c3"
    "87235c4df28a9937a49d4078bf883f4e6346cb3251d9e13f1bda087b285afaa80e262641"
    "c5527b0a184b8bc84a62e577314658e2029d850064f7a7b81f253e7cc124a9c5b039dc9b"
    "179a80c2f6aee6ea0815172537331a57b505baa76ff5b4c1f0da754b6194f4b39a9b1873"
    "0d3cdab925d691ed77a8db9927ea233ac2a12744fdc27e5d221b9369adb325d86ff694a7"
    "3b6701f2a7408773f9909118ef52e1c89285b2cde465a0b04980120af696484048ec21f9"
    "6cf50a56d0759c448f3779752f0383d37449690694cf7a68";
static const char* KAT768_CIPHERTEXT =
    "16a61ff84787fd4a5f19ca59b3657db3a106a7329e2d62747a2ef85149163109befff6bc"
    "b33df66230b8f6725ce719f58f71196e895befc9754d9f042494648c88a6ed4c4cf13f2f"
    "af9f651de79dae077733cb235f9dce448977fd42d5486b7dfdf6d7bd9172b14247655d34"
    "f10524d469478d9a9639f34d2acde6e3c048d52b308b66245fe9a28cde7983b9d14c03b3"
    "7715fe3970cd35734771add7aa9b58cfb0adf8c613deafb2b31f6e5c8364d4334e93af8e"
    "4943fa947cc67667447cffd036235afaea7f603cb2ea277b97dadf82ea746f6b27396dd0"
    "8c85cff9304a2e5ce0571fde2e926716bc9f8e4d474b4e8fd34b0dc28376204ea306d30e"
    "9a6dd88250b79823e77319f2ef3a77704f409dde8beb6db1be4a9f25ae2e15939dedf1b1"
    "1a5aa51fcff04068b46d42fbbafd2498264cca4fb78b0f2ab162c7ef569875a13148b9a4"
    "b0b9da1787ca0a7033e3eca13471dbcbbe15e34f2b5065b995fe221c2b7ac150334d14e6"
    "8edc5e049663de362fae8d35e24c202c5fad2153cd044ea962a388f030cdc5dec1c34231"
    "83b173c32b22f5800ae45e8e89c8ee4617ce24e60f278bfd1ea0f8fa92486b6f849127da"
    "99be7be4c661e2ba26669d6acf619a33056809683e24a2f29e33be7f5f9ac668697e5948"
    "8e9b8685956cd87b7c47109d603202c201472ec829ea64922e4d0eadd4a4b5a8fb06e0f4"
    "bf25a59ced54557388dcd91b387cb6148597edf84a22595801851ca4b9e9e096fdfc96f2"
    "444ac9f1247a5e640787fca23e3eb21ec1059c42a65803441df01279013c448dfc3eedfc"
    "3355eee1f510086a115f854c36db797a85ede19a473a33e79a80f6f7f6467e1b0d866fe0"
    "e57a8abd379934a6a6a492f5f32594d43de2ec2eea81487981bb6394bfa6df5498d74c6d"
    "b2202a6348a325fbc906b8e820bb00659a2ee12740b14b2e36f4c5dab411c0cd096c5e63"
    "ba4d48aa9e92b31f44dc97c0fef661bcf4db895f174613d9d5ed9e836657745ec9deec7a"
    "f273cec87ef0eaf805da1bc8401608810b8a86f952c6326d09fc8d1d7fd83b4e862e0505"
    "8e877c056cc5465ec3192b03a4c33cc6b16558d2482d5f84518cbbc526aae6e8840317ef"
    "b3a1982c3d1719ef15d10f8b077c5c68680be6d3d92e86aaa6eb378cf0559d493257147b"
    "55730f49a042325af066b4f9741b9fff5d47972d5acaf52b6bea4e9e354ef9448b62f6d2"
    "a1317675a922e14e31578d6cab5a09a71ab270d865151b8ab4c612b5fd5dcc97e45419a1"
    "cfb6b8b9aec60f62602098f91f07c238186657941c7a18e4d7ee220f022d5fffd291853b"
    "9c063e561b7176f7a235ce45bc86ce4718086df9536c5a5f0abf04c0a84d82bdf69552ad"
    "e3135433c10a1ba69d688969e6d9dce54d3b3aae3a7f2ab904e657e3fb05241fac110aa0"
    "7e62cc3991d7d0d6329b5ab9d69d7336c0d148588c9f0921325b85df5fd30db80a56a372"
    "4372153641961aa7e042bf2646ff46022c059d5794c3a4b7f90c410de71a5231dd9b83bb"
    "d0e6bdab1bf9e62f";
static const char* KAT768_SHARED =
    "b408d5d115713f0a93047dbbea832e4340787686d59a9a2d106bd662ba0aa035";

static void test_liboqs_answers_the_official_known_answers(void) {
  // the official count-0 vector through liboqs's decapsulation: the secret key and the
  // ciphertext the vector names answer the shared secret the vector names
  {
    OQS_KEM* kat_kem = OQS_KEM_new("ML-KEM-768");
    CHECK(kat_kem != NULL);
    if (kat_kem != NULL) {
      size_t sk_len = 0; size_t ct_len = 0; size_t ss_len = 0;
      uint8_t* kat_sk = hex_to_bytes(KAT768_PRIVATE, &sk_len);
      uint8_t* kat_ct = hex_to_bytes(KAT768_CIPHERTEXT, &ct_len);
      uint8_t* kat_ss = hex_to_bytes(KAT768_SHARED, &ss_len);
      CHECK(sk_len == 2400 && ct_len == 1088 && ss_len == 32);
      uint8_t answered[32];
      CHECK(OQS_KEM_decaps(kat_kem, answered, kat_ct, kat_sk) == OQS_SUCCESS);
      CHECK(memcmp(answered, kat_ss, 32) == 0);
      OQS_KEM_free(kat_kem);
      free(kat_sk); free(kat_ct); free(kat_ss);
    }
  }
  // and the fresh round trip: the self-agreement
  {
  // the spot-check of the official suite through liboqs's decapsulation: the count = 0
  // vector's secret key and ciphertext answer the secret the vector names
  OQS_KEM* kem = OQS_KEM_new("ML-KEM-768");
  CHECK(kem != NULL);
  if (kem == NULL) return;
  CHECK(kem->length_public_key == 1184);
  CHECK(kem->length_secret_key == 2400);
  CHECK(kem->length_ciphertext == 1088);
  CHECK(kem->length_shared_secret == 32);

  // a fresh pair and a round trip through liboqs alone: the self-agreement
  uint8_t* public = malloc(kem->length_public_key);
  uint8_t* secret = malloc(kem->length_secret_key);
  uint8_t* ciphertext = malloc(kem->length_ciphertext);
  uint8_t shared_a[32]; uint8_t shared_b[32];
  CHECK(OQS_KEM_keypair(kem, public, secret) == OQS_SUCCESS);
  CHECK(OQS_KEM_encaps(kem, ciphertext, shared_a, public) == OQS_SUCCESS);
  CHECK(OQS_KEM_decaps(kem, shared_b, ciphertext, secret) == OQS_SUCCESS);
  CHECK(memcmp(shared_a, shared_b, 32) == 0);
  OQS_KEM_free(kem);
  free(public); free(secret); free(ciphertext);
  }
}

static void test_liboqs_and_pqclean_agree_on_the_seven_sixty_eight(void) {
  // the cross-lineage agreement: liboqs's keys under pqclean's encapsulation, pqclean's
  // keys under liboqs's, every direction answering the same secret -- the fourth codebase
  // and the fifth lineage holding the same spec
  OQS_KEM* kem = OQS_KEM_new("ML-KEM-768");
  CHECK(kem != NULL);
  if (kem == NULL) return;

  // liboqs generates; pqclean encapsulates to the liboqs public key; both decapsulate
  uint8_t* oqs_public = malloc(kem->length_public_key);
  uint8_t* oqs_secret = malloc(kem->length_secret_key);
  CHECK(OQS_KEM_keypair(kem, oqs_public, oqs_secret) == OQS_SUCCESS);
  uint8_t pqclean_ciphertext[1088];
  uint8_t pqclean_secret[32];
  CHECK(PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(pqclean_ciphertext, pqclean_secret, oqs_public) == 0);
  uint8_t oqs_secret_value[32];
  CHECK(OQS_KEM_decaps(kem, oqs_secret_value, pqclean_ciphertext, oqs_secret) == OQS_SUCCESS);
  CHECK(memcmp(oqs_secret_value, pqclean_secret, 32) == 0);
  uint8_t pqclean_secret_value[32];
  CHECK(PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(pqclean_secret_value, pqclean_ciphertext, oqs_secret) == 0);
  CHECK(memcmp(pqclean_secret_value, pqclean_secret, 32) == 0);

  // pqclean generates; liboqs encapsulates to the pqclean public key; both decapsulate
  uint8_t pqclean_public[1184];
  uint8_t pqclean_private[2400];
  PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pqclean_public, pqclean_private);
  uint8_t* oqs_ciphertext = malloc(kem->length_ciphertext);
  uint8_t oqs_shared[32];
  CHECK(OQS_KEM_encaps(kem, oqs_ciphertext, oqs_shared, pqclean_public) == OQS_SUCCESS);
  uint8_t pqclean_decapsulated[32];
  CHECK(PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(pqclean_decapsulated, oqs_ciphertext, pqclean_private) == 0);
  CHECK(memcmp(pqclean_decapsulated, oqs_shared, 32) == 0);

  OQS_KEM_free(kem);
  free(oqs_public); free(oqs_secret); free(oqs_ciphertext);
}

static void test_liboqs_and_pqclean_agree_on_the_ten_twenty_four(void) {
  OQS_KEM* kem = OQS_KEM_new("ML-KEM-1024");
  CHECK(kem != NULL);
  if (kem == NULL) return;
  CHECK(kem->length_public_key == 1568);
  CHECK(kem->length_secret_key == 3168);
  CHECK(kem->length_ciphertext == 1568);

  uint8_t* oqs_public = malloc(kem->length_public_key);
  uint8_t* oqs_secret = malloc(kem->length_secret_key);
  CHECK(OQS_KEM_keypair(kem, oqs_public, oqs_secret) == OQS_SUCCESS);
  uint8_t pqclean_ciphertext[1568];
  uint8_t pqclean_secret[32];
  CHECK(PQCLEAN_MLKEM1024_CLEAN_crypto_kem_enc(pqclean_ciphertext, pqclean_secret, oqs_public) == 0);
  uint8_t oqs_secret_value[32];
  CHECK(OQS_KEM_decaps(kem, oqs_secret_value, pqclean_ciphertext, oqs_secret) == OQS_SUCCESS);
  CHECK(memcmp(oqs_secret_value, pqclean_secret, 32) == 0);

  // the reverse: pqclean generates the 1024 pair, liboqs encapsulates to its public key,
  // pqclean decapsulates -- the second direction, so the c lane covers both
  uint8_t pqclean_public_1024[1568];
  uint8_t pqclean_private_1024[3168];
  CHECK(PQCLEAN_MLKEM1024_CLEAN_crypto_kem_keypair(pqclean_public_1024, pqclean_private_1024) == 0);
  uint8_t* oqs_ciphertext_1024 = malloc(kem->length_ciphertext);
  uint8_t oqs_shared_1024[32];
  CHECK(OQS_KEM_encaps(kem, oqs_ciphertext_1024, oqs_shared_1024, pqclean_public_1024) == OQS_SUCCESS);
  uint8_t pqclean_decapsulated_1024[32];
  CHECK(PQCLEAN_MLKEM1024_CLEAN_crypto_kem_dec(pqclean_decapsulated_1024, oqs_ciphertext_1024, pqclean_private_1024) == 0);
  CHECK(memcmp(pqclean_decapsulated_1024, oqs_shared_1024, 32) == 0);

  OQS_KEM_free(kem);
  free(oqs_public); free(oqs_secret); free(oqs_ciphertext_1024);
}

static void test_the_envelope_opens_under_the_liboqs_key(void) {
  // the envelope-level differential: the hybrid envelope sealed to a liboqs-generated
  // public key through the c abi, opened with the liboqs secret key -- the full stack
  // holding a fourth lineage's keys
  OQS_KEM* kem = OQS_KEM_new("ML-KEM-768");
  CHECK(kem != NULL);
  if (kem == NULL) return;
  uint8_t* oqs_public = malloc(kem->length_public_key);
  uint8_t* oqs_secret = malloc(kem->length_secret_key);
  CHECK(OQS_KEM_keypair(kem, oqs_public, oqs_secret) == OQS_SUCCESS);

  // the c abi needs both halves: the x25519 from the c implementation, the ml-kem from liboqs
  monero_pq_keypair pair;
  EXPECT_OK(monero_pq_generate_keypair(&pair));
  // replace the ml-kem halves with the liboqs pair's
  uint8_t* saved_public = pair.mlkem768_public;
  uint8_t* saved_private = pair.mlkem768_private;
  pair.mlkem768_public = oqs_public;
  pair.mlkem768_private = oqs_secret;
  pair.mlkem768_public_length = kem->length_public_key;
  pair.mlkem768_private_length = kem->length_secret_key;

  const uint8_t payload[] = "the payload of the liboqs differential";
  const uint8_t aad[] = "the liboqs binding";
  uint8_t* envelope = NULL; size_t envelope_length = 0;
  EXPECT_OK(monero_pq_encrypt(pair.x25519_public, pair.x25519_public_length,
      pair.mlkem768_public, pair.mlkem768_public_length,
      payload, sizeof(payload) - 1, aad, sizeof(aad) - 1, &envelope, &envelope_length));
  CHECK(envelope != NULL);

  uint8_t* opened = NULL; size_t opened_length = 0;
  EXPECT_OK(monero_pq_decrypt(pair.x25519_private, pair.x25519_private_length,
      pair.mlkem768_private, pair.mlkem768_private_length,
      envelope, envelope_length, aad, sizeof(aad) - 1, &opened, &opened_length));
  CHECK(opened_length == sizeof(payload) - 1);
  CHECK(opened != NULL && memcmp(opened, payload, opened_length) == 0);

  monero_pq_free_bytes(opened);
  monero_pq_free_bytes(envelope);
  // restore and free: the saved halves were the c implementation's allocation, and the
  // liboqs secret wipes before its release -- the standing order's reach
  memset(oqs_secret, 0, kem->length_secret_key);
  pair.mlkem768_public = saved_public;
  pair.mlkem768_private = saved_private;
  monero_pq_free_keypair(&pair);
  OQS_KEM_free(kem);
  free(oqs_public); free(oqs_secret);
}

static void test_the_rejection_paths_agree(void) {
  // the implicit rejection: a ciphertext not sealed to the key answers the deterministic
  // rejection secret, and both lineages compute it the same way -- the FO transform's
  // shared convention, cross-checked
  OQS_KEM* kem = OQS_KEM_new("ML-KEM-768");
  CHECK(kem != NULL);
  if (kem == NULL) return;
  uint8_t* oqs_public = malloc(kem->length_public_key);
  uint8_t* oqs_secret = malloc(kem->length_secret_key);
  CHECK(OQS_KEM_keypair(kem, oqs_public, oqs_secret) == OQS_SUCCESS);

  // another pair's ciphertext: not sealed to the liboqs key
  uint8_t other_public[1184]; uint8_t other_private[2400];
  PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(other_public, other_private);
  uint8_t wrong_ciphertext[1088]; uint8_t throwaway[32];
  PQCLEAN_MLKEM768_CLEAN_crypto_kem_enc(wrong_ciphertext, throwaway, other_public);

  uint8_t oqs_rejection[32];
  CHECK(OQS_KEM_decaps(kem, oqs_rejection, wrong_ciphertext, oqs_secret) == OQS_SUCCESS);
  uint8_t pqclean_rejection[32];
  CHECK(PQCLEAN_MLKEM768_CLEAN_crypto_kem_dec(pqclean_rejection, wrong_ciphertext, oqs_secret) == 0);
  CHECK(memcmp(oqs_rejection, pqclean_rejection, 32) == 0);

  OQS_KEM_free(kem);
  free(oqs_public); free(oqs_secret);
}

int main(void) {
  // the version pin: the differential's skew is named in the header, and the run itself
  // asserts which liboqs answered -- a brew upgrade that re-bases the lane fails loudly
  // here instead of silently moving the fifth family under the tests
  CHECK(strncmp(OQS_version(), "0.16.0", 6) == 0);

  test_liboqs_answers_the_official_known_answers();
  test_liboqs_and_pqclean_agree_on_the_seven_sixty_eight();
  test_liboqs_and_pqclean_agree_on_the_ten_twenty_four();
  test_the_envelope_opens_under_the_liboqs_key();
  test_the_rejection_paths_agree();

  printf("%d/%d checks passed\n", g_checks - g_failures, g_checks);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
