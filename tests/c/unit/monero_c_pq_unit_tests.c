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

// the proofs of the hybrid envelope of the c abi: the round trip that returns the bytes it was
// given, the tampering and the wrong recipient and the different associated data that no envelope
// survives, and the fixture that monero-kotlin's MoneroPq sealed, which this implementation opens
// byte for byte: the two implementations prove their equivalence against each other

#include "monero_c_test.h"

#include <stdlib.h>
#include <string.h>

#include "utils/monero_c_pq.h"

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

static void test_the_round_trip_returns_the_payload(void) {
  monero_pq_keypair recipient;
  EXPECT_OK(monero_pq_generate_keypair(&recipient));

  const char* text = "the bytes that a wallet export holds";
  const uint8_t aad[] = "the associated data of the test";
  uint8_t* envelope = NULL;
  size_t envelope_length = 0;
  EXPECT_OK(monero_pq_encrypt(recipient.x25519_public, recipient.x25519_public_length,
      recipient.mlkem768_public, recipient.mlkem768_public_length,
      (const uint8_t*) text, strlen(text), aad, sizeof(aad) - 1, &envelope, &envelope_length));
  CHECK(envelope != NULL);
  CHECK(envelope_length > 0);

  uint8_t* opened = NULL;
  size_t opened_length = 0;
  EXPECT_OK(monero_pq_decrypt(recipient.x25519_private, recipient.x25519_private_length,
      recipient.mlkem768_private, recipient.mlkem768_private_length,
      envelope, envelope_length, aad, sizeof(aad) - 1, &opened, &opened_length));
  CHECK(opened_length == strlen(text));
  CHECK(memcmp(opened, text, opened_length) == 0);

  monero_pq_free_bytes(opened);
  monero_pq_free_bytes(envelope);
  monero_pq_free_keypair(&recipient);
}

static void test_the_empty_payload_and_the_large_payload_round_trip(void) {
  monero_pq_keypair recipient;
  EXPECT_OK(monero_pq_generate_keypair(&recipient));

  uint8_t* envelope = NULL;
  size_t envelope_length = 0;
  uint8_t* opened = NULL;
  size_t opened_length = 0;
  EXPECT_OK(monero_pq_encrypt(recipient.x25519_public, recipient.x25519_public_length,
      recipient.mlkem768_public, recipient.mlkem768_public_length,
      NULL, 0, NULL, 0, &envelope, &envelope_length));
  EXPECT_OK(monero_pq_decrypt(recipient.x25519_private, recipient.x25519_private_length,
      recipient.mlkem768_private, recipient.mlkem768_private_length,
      envelope, envelope_length, NULL, 0, &opened, &opened_length));
  CHECK(opened_length == 0);
  monero_pq_free_bytes(opened);
  monero_pq_free_bytes(envelope);

  enum { LARGE = 1 << 20 };
  uint8_t* large = malloc(LARGE);
  for (size_t i = 0; i < LARGE; i++) large[i] = (uint8_t) (i * 7);
  EXPECT_OK(monero_pq_encrypt(recipient.x25519_public, recipient.x25519_public_length,
      recipient.mlkem768_public, recipient.mlkem768_public_length,
      large, LARGE, NULL, 0, &envelope, &envelope_length));
  EXPECT_OK(monero_pq_decrypt(recipient.x25519_private, recipient.x25519_private_length,
      recipient.mlkem768_private, recipient.mlkem768_private_length,
      envelope, envelope_length, NULL, 0, &opened, &opened_length));
  CHECK(opened_length == LARGE);
  CHECK(memcmp(opened, large, LARGE) == 0);
  free(large);
  monero_pq_free_bytes(opened);
  monero_pq_free_bytes(envelope);
  monero_pq_free_keypair(&recipient);
}

static void test_no_wrong_recipient_tampering_or_different_aad_opens_the_envelope(void) {
  monero_pq_keypair recipient;
  monero_pq_keypair other;
  EXPECT_OK(monero_pq_generate_keypair(&recipient));
  EXPECT_OK(monero_pq_generate_keypair(&other));

  const uint8_t aad[] = "the associated data of the test";
  uint8_t* envelope = NULL;
  size_t envelope_length = 0;
  EXPECT_OK(monero_pq_encrypt(recipient.x25519_public, recipient.x25519_public_length,
      recipient.mlkem768_public, recipient.mlkem768_public_length,
      (const uint8_t*) "sealed", 6, aad, sizeof(aad) - 1, &envelope, &envelope_length));

  uint8_t* opened = NULL;
  size_t opened_length = 0;

  // the wrong recipient
  CHECK(monero_pq_decrypt(other.x25519_private, other.x25519_private_length,
        other.mlkem768_private, other.mlkem768_private_length,
        envelope, envelope_length, aad, sizeof(aad) - 1, &opened, &opened_length) == MONERO_ERROR);
  CHECK(opened == NULL);

  // the different associated data
  CHECK(monero_pq_decrypt(recipient.x25519_private, recipient.x25519_private_length,
        recipient.mlkem768_private, recipient.mlkem768_private_length,
        envelope, envelope_length, NULL, 0, &opened, &opened_length) == MONERO_ERROR);
  CHECK(opened == NULL);

  // the tampering of a byte of every field: the version, the ephemeral key, the ML-KEM ciphertext,
  // the nonce, the payload, and the tag, at the offsets the format's own lengths name
  const size_t ephemeral_offset = 1 + 4 + 40;
  const size_t ciphertext_offset = 1 + 4 + 44 + 4;
  const size_t nonce_offset = ciphertext_offset + 1088 + 4;
  const size_t payload_offset = nonce_offset + 12 + 4;
  const size_t fields[] = {0, ephemeral_offset, ciphertext_offset, nonce_offset, payload_offset, envelope_length - 1};
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    envelope[fields[i]] ^= 1;
    CHECK(monero_pq_decrypt(recipient.x25519_private, recipient.x25519_private_length,
          recipient.mlkem768_private, recipient.mlkem768_private_length,
          envelope, envelope_length, aad, sizeof(aad) - 1, &opened, &opened_length) == MONERO_ERROR);
    CHECK(opened == NULL);
    monero_pq_free_bytes(opened);
    opened = NULL;
    envelope[fields[i]] ^= 1;
  }

  // the truncation
  CHECK(monero_pq_decrypt(recipient.x25519_private, recipient.x25519_private_length,
        recipient.mlkem768_private, recipient.mlkem768_private_length,
        envelope, envelope_length - 4, aad, sizeof(aad) - 1, &opened, &opened_length) == MONERO_ERROR);
  CHECK(opened == NULL);

  monero_pq_free_bytes(envelope);
  monero_pq_free_keypair(&recipient);
  monero_pq_free_keypair(&other);
}

// the fixture that monero-kotlin's MoneroPq sealed with its own implementation, whose bytes this
// implementation must open without knowing anything of the library that sealed them: the two
// implementations prove their equivalence against each other, which is the differential that a
// migration to post-quantum cryptography leans on
static const char* FIXTURE_X25519_PRIVATE =
    "302e020100300506032b656e04220420c9cf8c18f6e2d21c5373ebdfe630183404c71332edfad6748979bc26642a06c4";

static const char* FIXTURE_MLKEM_PUBLIC =
    "662b9cd5a96538b1467a3b6475e0265d4ca3347bc7a25a961e8315cb5c5d41b58fbc296e9c2016ae7c0bbe987f6a19419982"
    "3ac8dbcf61b8ab293a0c3fd9b3b6a89db4ba3364420dc2f57bb8f450dc56674b342b134b6da24481735ac19a535873002cb1"
    "838869087cc80105df4b488de50d6136678f2a801ee930147464135833bfdaa52b577bb098848ce2c3c43506dab73c2d4492"
    "7a843cef5965de9c44b5da277d1194c8f7a1eabba40f7a120250a9975519524439614222ba582ec850254647b18c804c0232"
    "82fe6b7516b40714cb9c37e8c70c85777295101ab63c21496647ca111e8107e6973ebc52c0241555f19cb4f661ae510a8b07"
    "cb08ceea253cc6674f657116714000f1a77d73144d4428d76a4ec918ac4985c7d1c9cfbf0a170d1945a5bc1be0d3bb76eac3"
    "235646a3c9ce45030a53b0c3d139008f8a1464e30706abc5d137692862ba50832641b668f166940232a02d2a77034a3ee664"
    "a71a1a4adcb77caa09268a4337ea1961926734c614bd50d327c7fcb87db0a9326195d56086b913402b222c17acb3e9a870eb"
    "d7aa4032a74a2041eda841ed86c2ba036d335a9ed7894b9eb644bf701f9cdb0f517045c2e17d3b49c562a199dc48c6c9b43c"
    "08340199e137a3ab05aa2bb4214293ed6514980bba6c8a4743079fb441a21284a338809c5c9ac292c57d35740d53e56fdd36"
    "ca6674263f5651cc50a3eabc96ba0bb921216079215e29e9a795910dd6e2168374204ff3c723a2408ac052a7cb90c13b36e1"
    "324a30b4183f127acd2b8fc17a580c165782dab028b1555c0a715122b4e2fa1b3bb9a86654cad0eb80cf77c4e18221364824"
    "82538ea0b1953bfc05c17bcf4605b91bbb5953bc5bb507a22ae21116ea9872e2bba4aa9a6461566de4c04f797a5f4553f9c8"
    "ab5ae7c8f5837bd5a941d9357a9560981471785ce69a6147209c00539ec827aad646b6654991e60511921de8695d70192085"
    "b9c63b7a86a675418ed7a8157003ea0c3f7fc1c10f57bb9e057d9f9cb3163a7305c244cc70360a2b29f460b27e7418ca5c54"
    "95f2af18953c0a577a721a713cb92779d53d4a711326235e569738a274aaca233fa15870b57a16c7658a2e45878dca937a1b"
    "6ebe40c1cbc97eeac433979071b898a6e8dc2358a8b416e9bb0f9728a6e06ad187477c4a6b8f20b3b18aaf5073497a88cd27"
    "828de1a6ab0f9b2bbb93249b561aaa27bbd43c9e96f361dd0aa2aa4c4d487b2b99a076c8d743152a7ebf5186a3b3324bb1b0"
    "8ad16090fbc1e4e634fd0a74111139f00535de64c484c545004131680702d5505745777f4712c20c88782cf0523b27654a91"
    "c8dec6275c19ab6e19b744c49e30827cb16b524eb92439d71df4a9b1cd86a009d4c8a4a84ac31223c9e905b523cffe7c300c"
    "b2ce7d54ad7c2090ea540f0db5022cf052c4e8a73ca75b707c5eac831ed6809f0f4ca089a35ff738cd2d7ca731db79195b15"
    "7c1a4e760a931e933b41b48aa18a116e308ae22c512787cbc14149cc70c61771b775c76104f518e6b3be1485145eebc72334"
    "4b62368fe806320fb5a291c0462bd247c2392bddd0bae03a794698a5fda86f4a256ba088afd9dac93739a4400384d6eba25b"
    "b1909724658abaa2e8f1bd673a91043a1cd843fe96570fd35ab6619e49b607dc6b56";

static const char* FIXTURE_MLKEM_PRIVATE =
    "f4e66bc14345813466a7e516152805251477825b6c00d38ce74ac371145ef844b51d668ab9d4679e943b4e7c245834961b99"
    "103668059ed38171551d66469e925962ac0a316f06c083689829f486c4c5ae6162669413c990190a9c8477b2e4280174708b"
    "827d213c5cefb0730e07b8ffdb795c6c6e884152d3c50f86628f33e47f981b6435442886d538cc871cc63b01c2962f5b8727"
    "66bc943701ce230630f99666caf8ce75122292d3b547a4607b20825b484ca20470005a7438c991ecbb32aa1b642849adce37"
    "1b412ba4be3b08f544a6699b0e69a976d5e1be19e0a4d86578b6b3825127bd66e78f3e1004d7393529fb04f9222a61634ff7"
    "2a327ee7a4a7621883c7996e6928a9f31c362a5e6fc0a73e7620bf5c2fb111cf85cbc681d5b52149a44f37365928081bab29"
    "d28114709a69798b70a2a136d3b441cd1799317b2b0eba7212a24eee186e28312b50d07387f466bdfc677af5cd64d9a8be92"
    "177c7360fda60a13981a1c52337976963f879c6f11bf25c34c2c889674c877336021f32164de7b3897da13dc31b91ea23ae6"
    "2469c2010fec83b237b4c2dcf49aa5eca68789c2426b88d1abc432b97ed70023c5b952821650bbb7882d91454183468a24b9"
    "1b2c26bd837d6c228d550619536a472a554449f13b5d95922e303fcb4b9c1db7bcc806aea5e053bab38830478958a0ad5e09"
    "c5ba180dd6676787fa0c81d79b473b54dc753d03ec84679bafc6c7ce6aa3944be14e2c5674799b49461ab96b5879d1d228c2"
    "f4b5c02c6c9d4a12f4f7c57686370c699a7a7713bfc26243c7930a8874de31b5c31a383d10bbdf57c9bb40cfa530ae0fe111"
    "a7b4889b3acaa11c6a4a54c35b6cce38c88f807b29377647f3aacc2b138c6ca898e0f2b835296fb96c183e0763a682cb0e3b"
    "67dea828e8d31b2f532070f62519c9750da42f05883d67908e3dc24987660b698639a53042ef9552a4e1c72eeb82eb30cefd"
    "29c2b1540f02f705f755815013760ff0acd73a0c37d692794694264a5b087c45813a1f8314242892a611ba4e340b2ce60b5e"
    "14191f0961944b93627337bd68568c7de2996597cbe482c431405ad95acfec0c1bcad4b10df84b087b1b46db0d87746245b4"
    "6d6a52ad31730ab9019cab71c93bb44aeff5c016d20a7a9716afba5aff59287da38239d2cf9683103a5c6d900c4488914ef2"
    "71866e74c99afa6842cc5f282ac564623d903c92520cc72bf0103f2bbe59b67a06d357284c870586c374970c1c64403fb24c"
    "12696f69c48df3f84695a08552e58f8d56be8bb3064be40b0d3001ec81bcda679d2bdc73780206d85676b99a13f33713924c"
    "6bb82bc35ec281037b2360874571378ad825a58871447c815b058040c7b21e023950a4d139cf7919567111ec308bb8e1c2d7"
    "72a5e161680318ab8cf640273ab06c58bc6913117437aac9aa734fea851621b217e736cbd3cb76094be12807e1686310084b"
    "ede00938f02da38070e825ba1dc1cea32812d292c139752adad72933d3037890a2b35172c489b2043229aa2a0b9b9257f4eb"
    "5545da0ef007cb7f1a19dfccc9f3da96b9019cd20aaca0b83044dc3187399c6945a646c0071d588ebc9802a1cc73ded0cc0e"
    "4537662b9cd5a96538b1467a3b6475e0265d4ca3347bc7a25a961e8315cb5c5d41b58fbc296e9c2016ae7c0bbe987f6a1941"
    "99823ac8dbcf61b8ab293a0c3fd9b3b6a89db4ba3364420dc2f57bb8f450dc56674b342b134b6da24481735ac19a53587300"
    "2cb1838869087cc80105df4b488de50d6136678f2a801ee930147464135833bfdaa52b577bb098848ce2c3c43506dab73c2d"
    "44927a843cef5965de9c44b5da277d1194c8f7a1eabba40f7a120250a9975519524439614222ba582ec850254647b18c804c"
    "023282fe6b7516b40714cb9c37e8c70c85777295101ab63c21496647ca111e8107e6973ebc52c0241555f19cb4f661ae510a"
    "8b07cb08ceea253cc6674f657116714000f1a77d73144d4428d76a4ec918ac4985c7d1c9cfbf0a170d1945a5bc1be0d3bb76"
    "eac3235646a3c9ce45030a53b0c3d139008f8a1464e30706abc5d137692862ba50832641b668f166940232a02d2a77034a3e"
    "e664a71a1a4adcb77caa09268a4337ea1961926734c614bd50d327c7fcb87db0a9326195d56086b913402b222c17acb3e9a8"
    "70ebd7aa4032a74a2041eda841ed86c2ba036d335a9ed7894b9eb644bf701f9cdb0f517045c2e17d3b49c562a199dc48c6c9"
    "b43c08340199e137a3ab05aa2bb4214293ed6514980bba6c8a4743079fb441a21284a338809c5c9ac292c57d35740d53e56f"
    "dd36ca6674263f5651cc50a3eabc96ba0bb921216079215e29e9a795910dd6e2168374204ff3c723a2408ac052a7cb90c13b"
    "36e1324a30b4183f127acd2b8fc17a580c165782dab028b1555c0a715122b4e2fa1b3bb9a86654cad0eb80cf77c4e1822136"
    "482482538ea0b1953bfc05c17bcf4605b91bbb5953bc5bb507a22ae21116ea9872e2bba4aa9a6461566de4c04f797a5f4553"
    "f9c8ab5ae7c8f5837bd5a941d9357a9560981471785ce69a6147209c00539ec827aad646b6654991e60511921de8695d7019"
    "2085b9c63b7a86a675418ed7a8157003ea0c3f7fc1c10f57bb9e057d9f9cb3163a7305c244cc70360a2b29f460b27e7418ca"
    "5c5495f2af18953c0a577a721a713cb92779d53d4a711326235e569738a274aaca233fa15870b57a16c7658a2e45878dca93"
    "7a1b6ebe40c1cbc97eeac433979071b898a6e8dc2358a8b416e9bb0f9728a6e06ad187477c4a6b8f20b3b18aaf5073497a88"
    "cd27828de1a6ab0f9b2bbb93249b561aaa27bbd43c9e96f361dd0aa2aa4c4d487b2b99a076c8d743152a7ebf5186a3b3324b"
    "b1b08ad16090fbc1e4e634fd0a74111139f00535de64c484c545004131680702d5505745777f4712c20c88782cf0523b2765"
    "4a91c8dec6275c19ab6e19b744c49e30827cb16b524eb92439d71df4a9b1cd86a009d4c8a4a84ac31223c9e905b523cffe7c"
    "300cb2ce7d54ad7c2090ea540f0db5022cf052c4e8a73ca75b707c5eac831ed6809f0f4ca089a35ff738cd2d7ca731db7919"
    "5b157c1a4e760a931e933b41b48aa18a116e308ae22c512787cbc14149cc70c61771b775c76104f518e6b3be1485145eebc7"
    "23344b62368fe806320fb5a291c0462bd247c2392bddd0bae03a794698a5fda86f4a256ba088afd9dac93739a4400384d6eb"
    "a25bb1909724658abaa2e8f1bd673a91043a1cd843fe96570fd35ab6619e49b607dc6b567ad1d645a80ade5b1212f094dfa8"
    "435a91913d7fcaee3a703a8531c6b337fa93a7b4c1cedbe8f5020f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a";

static const char* FIXTURE_X25519_PUBLIC =
    "302a300506032b656e03210032151330e7f41dd6ccdcb15eae710820b5d830670ae3406cdb6222fa44d3192a";

static const char* FIXTURE_ENVELOPE =
    "010000002c302a300506032b656e0321005d210aba333ee0270986a45c35d9fc7702f161b58110a107043959cfc8b9285000"
    "00044019fa1d52e225e3f7545c2b154291b4e57ae8b8a7df5a90c9203ca8ff0428b742aaa829553fb6ff6165cf68280c2220"
    "75c90182a86d8273f4016cf3c5d40994039e74ecf019f86ec3b16bd77b347f4c854dd74b3de8a3c8b51cf892d214fcc7926d"
    "2a96cda039a8a81dacf6f9cb0fb3dd337ba787e97ac96de67788f011551570398c30c978a90ce3424648d79d6775d36ccc67"
    "40610b9f116b916e387d6dfff6af64e52d207c7af700e4e4e7a281827b17280fad112a49ba12e9c574d550a7c51b02d936a7"
    "073e7ab8672c9b82655b3002c8eacf5b15d767c0d6e1c3455dca2ae5e60a82e1b7cf59d0c7b2daa75aa05fbd99330a7d050b"
    "b3061d33f36cc5bcd424697fd89e962431af150c0334a5755ee979f838d404a0c29a0da50e61ba5cbdbd554ac0d6cf4ada53"
    "2bc715836c8661fb17e48c0ee7926df331c01da422f88745837eb819fd3dba0926f6ca3de31415bc7cd8b5dd4f59a9a76f84"
    "672064fb79292076611ce1306cc4451785feaf2e9902b71cd88f3084aea581d867d93c033efa7a11c036186f53d1b411e419"
    "70b34a18faffe2320950a00caed1ac191d41366ae2bc079634046a739954a3181e6cefa64d78fa6dc31a5edf2cb3ecd3ac8f"
    "702b085a97ce51cfae1cf1dcc72317140645b43f571066fe9c8cb6b391494063d6814bb349e7c716554c545dbbf45410fce0"
    "961cacb2c8cf4c866b071c81de738240b8375bb4c10cdaa7ef7d2b4bec9630366f0686c9f716d00c1e45d620adfcf43b06f9"
    "9f4995d9fe7a36a1bc55cff5b13eb2de13f4e4e6d70e0e9c366ebff70972a10067d30b33c195cbf7103664c4c7c96c2f0b9d"
    "0f94663d24c5871b8e6e91d493ef3ae103e5d8443f60153d5fbd168bab401060d6709e4463e5dac74e3b35dba2f76b2503a8"
    "eb0dceb0e3e9df21b7defeedd34890df4c9400c1cc18dcf02503e5c9ad2643f6d7f7b21f0ae03d956675647e05f2f20c4de5"
    "3aee4b9412627ec2b0917e46b0cd8dfe199a10c68f964f9215d40ea0e15b7bc84dbf53f929c17f3f67de2a64adf5a1a3e690"
    "fc039ccbae4964b320e3c04f97bd0caa68e963951419604f6f5ebbf3adb2c52138c2033ec59d0e707a587273009642700bbf"
    "ad627cb6b66ae5d661ce7564b82a229b00881db173fd24bd50874d54e3651c59ab9539bc0205fe57d9f4a64b37e2723b66dc"
    "ddea4b3bbe980b68f5f7b3bc7428323842d50be234279d2c05129d5ba4a366b2ae3cf1a43eacd690fd4c0693daaebe956da9"
    "fd0c1fa23b45d5e8f8bb09bd0f37e1af813def1429ae2a2d95ec59d58a1d75dbc68a9e239e9b207dbd9a41d3a03e9fbe591e"
    "3944fda222ddd2726658d23908eb6727e0b6a747aba01ae4efe1227325faeef2f14644d0321ce3b688e6c9a3de36bce529ba"
    "d540dcac4b3259f4b4096c9587adc0f82b4fec22cd9ded504a53c6bbc6c721dadddbc0150308dea1e5987e81f9214cdf7edc"
    "7ad439e7ce0d2b849f1a169453669fa8083061684dba1505db97d859000a7b4d79af2ac79ac47633fb0000000c404c1bc724"
    "67b96355a886ad0000004332579eaa34ea5d77c8d469cb489b6e06f30a0d8d35bd7ac97e160b10396e453c70c4cef5cf49b3"
    "0dce1eac0140c64f927b0b84e0c07d8b35a9a0bf99673058ab3d4fa3";
// the envelope that the RUST implementation of the conformance program sealed with the
// fixture's key pair, which this reader must open to the same payload: the third voice of the
// differential, whose code base shares nothing with BouncyCastle or PQClean
static const char* RUST_ENVELOPE =
    "010000002c302a300506032b656e03210091cd6d62d137a4b2da224d5ad2def5594652591bf711bdc45fc43fd37e1bab0e00"
    "0004407c7dafed13298dfeb601dca24df0b2205affec65ccd49a4523770bf113feffc0b67cc2754ef52fe08dd3f0b87ae17f"
    "f6a7418963e67bb9fc2d8915fab4e3b614feb5f85d32231f7bb48fc5405fd4c04d8753e9818af2b3c2143f4e861ff5bc001f"
    "77850e13ab43b969d68079b7e15dd252fd240d3ebe35ded55c6a364e56599f30fbd22fa2a4bc7432f90dcd1dcb412d4639b0"
    "9d06b5fc6de085b461bd2b3dfc9b7d3c0f42852cae5de4bf07035cde713c238455454d35365a874cc2f61b04f4a6c3e67199"
    "36c547409bf6b2f7e2930a7163d4f96146ce4205d0814c4d2fea9944cf8c5941938fa6fd077d2ff3198765ba3716c12ec3fa"
    "4235f72d799b5f1fdddb8199eb99867dfe6f256799eaa275dc1dd6ff6b628ee8ed15fdb4c01c74ba4c8501e0cd26d793ac28"
    "963d83741cd7616987448c0287071f868c4dffcd4e11064fd338518c5b923731c6c9fd0d4c53f1a20b398c4a0839978aa101"
    "b3b85caf269bc46680e6ee16f8972ddd3c8b5fe1f1f98f120d87a2442e2bfe37916c0af3245b176b26c877ebbe0f70cf5c16"
    "94c962d238775ef478d65a5d553a24f3d67a751596db0319c512d7ad8923655eab70ae9fd8781945e13dd15e0222796b7f7e"
    "d5a0dc9dc452ece846ea18648adc7c223887a45aafd9494f162db82bc9ac8a1f2f693cdc2e8a3fa917191e5002591c6409a8"
    "e59a314ed00c656edbf7ae4e0bf85c45980dbea7c17cb42e34c7e553d022248d90884c303be57056f4ea72823355acefd73b"
    "5a415c4331b365699c1d0189f0a6e2a8ddd46a343aa61db54ce81ab59c187f12ffa94acfcbfe83599b40977d8fdd50730bbb"
    "7792f2c6b3c8f442ae59eb307688e715f3e4c64527198c6f2cb12b881c03a070ff8a6fcbc465a4f0cfaf0dcff26db66ab22f"
    "abfe5e2565fc89f070f82a774e5149e543ff74abdf5ee17cf39dcd78ac5aa2c99e32ac7dd6d32597e5bef8c875c1a5791680"
    "c4dddcd7f6b3b60079a1a16f10de5bdc8d20cff56b138e5a4f19b2fe7a6d69eba36bdb71385899d10efd56bb49d410a681ce"
    "fa07bb7c2a4cea8edb2bd3743ef994a865ffc5e1f370776d77d47cd51e3a1b77b8228158a219425f7610eb90485ba0684ef8"
    "4a692527b039615c0cbd1df59f89a699ef2a0cd1473d5a6fe1c6fcc88f731c76ebe7d0dd0bd3900f55c6b851b349d49d5be2"
    "734949997498eb23424d47d1110b5b009d9496025e5ce3dcc0a2801713a1143eecf168a4c7d07275fccc71667838744c65e4"
    "1695d580b8aa65c2a093e012df83a65e9d1085e1a3f223aba2714a898542c5f7bec623698eab892a68b191539af1528e814d"
    "93238307e92158401971473bcdbfa56887fcba04c0cb5a024cb4a27e90e1e980824039de818799a30c3ac3c6ae529de9fb49"
    "8aebb02e212792d24f46359d94991f6992934f5abbcbd1fc0dd03e2db0f4459ca16b11e4a99d976d43237745a644f4dbe207"
    "5696e72d9e499c13b3fe8934d5bc9f0bae72cff86667386857ae0aa1a89a68975c5fd5d1cf00cdc6000000000c312fef3080"
    "5b3e1cf371077c00000043cfb52be7df1e8fa9560cd919f4a4c8ad50aed295a49603e0fd8d3b3a951e778be5931671937001"
    "ca95ec645c99532afbc5c33808ef2c3a6a7c9db1b451a56a056b323e";


static const char* FIXTURE_PLAINTEXT =
    "746865206c696768742077616c6c65742773206578706f72742c207365616c656420666f"
    "7220746865206d6967726174696f6e";

static void test_the_fixture_that_kotlin_sealed_opens_here(void) {
  size_t x25519_private_length, mlkem_public_length, mlkem_private_length, x25519_public_length, envelope_length, plaintext_length;
  uint8_t* x25519_private = hex_to_bytes(FIXTURE_X25519_PRIVATE, &x25519_private_length);
  uint8_t* mlkem_public = hex_to_bytes(FIXTURE_MLKEM_PUBLIC, &mlkem_public_length);
  uint8_t* mlkem_private = hex_to_bytes(FIXTURE_MLKEM_PRIVATE, &mlkem_private_length);
  uint8_t* x25519_public = hex_to_bytes(FIXTURE_X25519_PUBLIC, &x25519_public_length);
  uint8_t* envelope = hex_to_bytes(FIXTURE_ENVELOPE, &envelope_length);
  uint8_t* plaintext = hex_to_bytes(FIXTURE_PLAINTEXT, &plaintext_length);

  CHECK(x25519_public_length == 44);
  CHECK(mlkem_public_length == 1184);
  CHECK(mlkem_private_length == 2400);

  const uint8_t aad[] = "monero-pq-fixture-v1";
  uint8_t* opened = NULL;
  size_t opened_length = 0;
  EXPECT_OK(monero_pq_decrypt(x25519_private, x25519_private_length,
      mlkem_private, mlkem_private_length,
      envelope, envelope_length, aad, sizeof(aad) - 1, &opened, &opened_length));
  CHECK(opened_length == plaintext_length);
  CHECK(memcmp(opened, plaintext, opened_length) == 0);

  monero_pq_free_bytes(opened);
  free(x25519_private);
  free(mlkem_public);
  free(mlkem_private);
  free(x25519_public);
  free(envelope);
  free(plaintext);
}


// the envelope that the rust implementation sealed with the fixture's key pair: the c reader
// opens it to the same payload, which proves the three-way differential of the program
static void test_the_rust_envelope_opens(void) {
  size_t x25519_private_length, mlkem_private_length, envelope_length, opened_length;
  uint8_t* x25519_private = hex_to_bytes(FIXTURE_X25519_PRIVATE, &x25519_private_length);
  uint8_t* mlkem_private = hex_to_bytes(FIXTURE_MLKEM_PRIVATE, &mlkem_private_length);
  uint8_t* envelope = hex_to_bytes(RUST_ENVELOPE, &envelope_length);
  const uint8_t aad[] = "monero-pq-fixture-v1";

  uint8_t* opened = NULL;
  CHECK(monero_pq_decrypt(x25519_private, x25519_private_length, mlkem_private, mlkem_private_length,
        envelope, envelope_length, aad, sizeof(aad) - 1, &opened, &opened_length) == MONERO_OK);
  CHECK(opened != NULL);
  CHECK(opened_length == 51);
  CHECK(memcmp(opened, "the light wallet's export, sealed for the migration", 51) == 0);

  monero_pq_free_bytes(opened);
  free(envelope);
  free(mlkem_private);
  free(x25519_private);
}

static void test_the_null_inputs_answer_errors_never_crashes(void);

int main(void) {
  test_the_round_trip_returns_the_payload();
  test_the_empty_payload_and_the_large_payload_round_trip();
  test_no_wrong_recipient_tampering_or_different_aad_opens_the_envelope();
  test_the_fixture_that_kotlin_sealed_opens_here();
  test_the_rust_envelope_opens();
  test_the_null_inputs_answer_errors_never_crashes();

  printf("%d/%d checks passed\n", g_checks - g_failures, g_checks);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}


// the null-input battery: every function of the pq surface, called with the null pointers
// and the zero lengths a hostile or careless caller can pass, must answer MONERO_ERROR (or
// the frees' own tolerance) and never crash -- the broad process audit found the coverage
// held three functions; this battery holds them all
static void test_the_null_inputs_answer_errors_never_crashes(void) {
  monero_pq_keypair pair;
  monero_pq_signing_keypair signing;
  monero_pq_triple_keypair triple;

  // the generators answer errors on the null holder
  EXPECT_ERR(monero_pq_generate_keypair(NULL));
  EXPECT_ERR(monero_pq_generate_signing_keypair(NULL));
  EXPECT_ERR(monero_pq_generate_triple_keypair(NULL));

  // the frees tolerate the null (the release contract: a caller may free what was never
  // allocated, which must not crash and must not answer)
  monero_pq_free_keypair(NULL);
  monero_pq_free_signing_keypair(NULL);
  monero_pq_free_triple_keypair(NULL);
  monero_pq_free_bytes(NULL);

  // the seal and the open answer errors on the null parts
  EXPECT_OK(monero_pq_generate_keypair(&pair));
  const uint8_t payload[4] = {1, 2, 3, 4};
  uint8_t* envelope = NULL; size_t envelope_length = 0;
  EXPECT_ERR(monero_pq_encrypt(NULL, 0, pair.mlkem768_public, pair.mlkem768_public_length,
      payload, sizeof(payload), NULL, 0, &envelope, &envelope_length));
  EXPECT_ERR(monero_pq_encrypt(pair.x25519_public, pair.x25519_public_length, NULL, 0,
      payload, sizeof(payload), NULL, 0, &envelope, &envelope_length));
  EXPECT_ERR(monero_pq_encrypt(pair.x25519_public, pair.x25519_public_length,
      pair.mlkem768_public, pair.mlkem768_public_length, NULL, sizeof(payload), NULL, 0,
      &envelope, &envelope_length));
  EXPECT_ERR(monero_pq_encrypt(pair.x25519_public, pair.x25519_public_length,
      pair.mlkem768_public, pair.mlkem768_public_length, payload, sizeof(payload), NULL, 0,
      NULL, &envelope_length));
  EXPECT_ERR(monero_pq_encrypt(pair.x25519_public, pair.x25519_public_length,
      pair.mlkem768_public, pair.mlkem768_public_length, payload, sizeof(payload), NULL, 0,
      &envelope, NULL));

  uint8_t* opened = NULL; size_t opened_length = 0;
  EXPECT_ERR(monero_pq_decrypt(NULL, 0, pair.mlkem768_private, pair.mlkem768_private_length,
      payload, sizeof(payload), NULL, 0, &opened, &opened_length));
  EXPECT_ERR(monero_pq_decrypt(pair.x25519_private, pair.x25519_private_length, NULL, 0,
      payload, sizeof(payload), NULL, 0, &opened, &opened_length));
  EXPECT_ERR(monero_pq_decrypt(pair.x25519_private, pair.x25519_private_length,
      pair.mlkem768_private, pair.mlkem768_private_length, NULL, sizeof(payload), NULL, 0,
      &opened, &opened_length));
  EXPECT_ERR(monero_pq_decrypt(pair.x25519_private, pair.x25519_private_length,
      pair.mlkem768_private, pair.mlkem768_private_length, payload, sizeof(payload), NULL, 0,
      NULL, &opened_length));
  EXPECT_ERR(monero_pq_decrypt(pair.x25519_private, pair.x25519_private_length,
      pair.mlkem768_private, pair.mlkem768_private_length, payload, sizeof(payload), NULL, 0,
      &opened, NULL));

  // the triple seal and open, the same discipline
  EXPECT_OK(monero_pq_generate_triple_keypair(&triple));
  // the quad's own null positions: every pointer argument in its turn
  {
    static uint8_t hqc_public[2241];
    EXPECT_ERR(monero_pq_encrypt_quad(NULL, 0, triple.mlkem768_public, triple.mlkem768_public_length,
        triple.mlkem1024_public, triple.mlkem1024_public_length, hqc_public, sizeof(hqc_public),
        payload, sizeof(payload), NULL, 0, &envelope, &envelope_length));
    EXPECT_ERR(monero_pq_encrypt_quad(triple.x25519_public, triple.x25519_public_length, NULL, 0,
        triple.mlkem1024_public, triple.mlkem1024_public_length, hqc_public, sizeof(hqc_public),
        payload, sizeof(payload), NULL, 0, &envelope, &envelope_length));
    EXPECT_ERR(monero_pq_encrypt_quad(triple.x25519_public, triple.x25519_public_length,
        triple.mlkem768_public, triple.mlkem768_public_length, NULL, 0, hqc_public, sizeof(hqc_public),
        payload, sizeof(payload), NULL, 0, &envelope, &envelope_length));
    EXPECT_ERR(monero_pq_encrypt_quad(triple.x25519_public, triple.x25519_public_length,
        triple.mlkem768_public, triple.mlkem768_public_length, triple.mlkem1024_public,
        triple.mlkem1024_public_length, NULL, 0,
        payload, sizeof(payload), NULL, 0, &envelope, &envelope_length));
    EXPECT_ERR(monero_pq_encrypt_quad(triple.x25519_public, triple.x25519_public_length,
        triple.mlkem768_public, triple.mlkem768_public_length, triple.mlkem1024_public,
        triple.mlkem1024_public_length, hqc_public, sizeof(hqc_public),
        payload, sizeof(payload), NULL, 0, NULL, 0));
  }

  EXPECT_ERR(monero_pq_encrypt_triple(NULL, 0, triple.mlkem768_public,
      triple.mlkem768_public_length, triple.mlkem1024_public, triple.mlkem1024_public_length,
      payload, sizeof(payload), NULL, 0, &envelope, &envelope_length));
  EXPECT_ERR(monero_pq_encrypt_triple(triple.x25519_public, triple.x25519_public_length,
      NULL, 0, triple.mlkem1024_public, triple.mlkem1024_public_length,
      payload, sizeof(payload), NULL, 0, &envelope, &envelope_length));
  EXPECT_ERR(monero_pq_encrypt_triple(triple.x25519_public, triple.x25519_public_length,
      triple.mlkem768_public, triple.mlkem768_public_length, NULL, 0,
      payload, sizeof(payload), NULL, 0, &envelope, &envelope_length));
  EXPECT_ERR(monero_pq_encrypt_triple(triple.x25519_public, triple.x25519_public_length,
      triple.mlkem768_public, triple.mlkem768_public_length, triple.mlkem1024_public,
      triple.mlkem1024_public_length, NULL, sizeof(payload), NULL, 0, &envelope, &envelope_length));
  EXPECT_ERR(monero_pq_encrypt_triple(triple.x25519_public, triple.x25519_public_length,
      triple.mlkem768_public, triple.mlkem768_public_length, triple.mlkem1024_public,
      triple.mlkem1024_public_length, payload, sizeof(payload), NULL, 0, NULL, &envelope_length));
  EXPECT_ERR(monero_pq_encrypt_triple(triple.x25519_public, triple.x25519_public_length,
      triple.mlkem768_public, triple.mlkem768_public_length, triple.mlkem1024_public,
      triple.mlkem1024_public_length, payload, sizeof(payload), NULL, 0, &envelope, NULL));
  EXPECT_ERR(monero_pq_decrypt_triple(NULL, 0, triple.mlkem768_private,
      triple.mlkem768_private_length, triple.mlkem1024_private, triple.mlkem1024_private_length,
      payload, sizeof(payload), NULL, 0, &opened, &opened_length));
  EXPECT_ERR(monero_pq_decrypt_triple(triple.x25519_private, triple.x25519_private_length,
      NULL, 0, triple.mlkem1024_private, triple.mlkem1024_private_length,
      payload, sizeof(payload), NULL, 0, &opened, &opened_length));
  EXPECT_ERR(monero_pq_decrypt_triple(triple.x25519_private, triple.x25519_private_length,
      triple.mlkem768_private, triple.mlkem768_private_length, NULL, 0,
      payload, sizeof(payload), NULL, 0, &opened, &opened_length));
  EXPECT_ERR(monero_pq_decrypt_triple(triple.x25519_private, triple.x25519_private_length,
      triple.mlkem768_private, triple.mlkem768_private_length, triple.mlkem1024_private,
      triple.mlkem1024_private_length, NULL, sizeof(payload), NULL, 0, &opened, &opened_length));
  EXPECT_ERR(monero_pq_decrypt_triple(triple.x25519_private, triple.x25519_private_length,
      triple.mlkem768_private, triple.mlkem768_private_length, triple.mlkem1024_private,
      triple.mlkem1024_private_length, payload, sizeof(payload), NULL, 0, NULL, &opened_length));
  EXPECT_ERR(monero_pq_decrypt_triple(triple.x25519_private, triple.x25519_private_length,
      triple.mlkem768_private, triple.mlkem768_private_length, triple.mlkem1024_private,
      triple.mlkem1024_private_length, payload, sizeof(payload), NULL, 0, &opened, NULL));

  // the authenticated seal and open, the same discipline
  EXPECT_OK(monero_pq_generate_signing_keypair(&signing));
  EXPECT_ERR(monero_pq_seal_authenticated(NULL, 0,
      pair.mlkem768_public, pair.mlkem768_public_length,
      signing.ed25519_public, signing.ed25519_public_length, signing.mldsa65_public,
      signing.mldsa65_public_length, signing.ed25519_private, signing.ed25519_private_length,
      signing.mldsa65_private, signing.mldsa65_private_length, payload, sizeof(payload),
      NULL, 0, &envelope, &envelope_length));
  EXPECT_ERR(monero_pq_open_authenticated(NULL, 0, pair.mlkem768_private,
      pair.mlkem768_private_length, signing.ed25519_public, signing.ed25519_public_length,
      signing.mldsa65_public, signing.mldsa65_public_length, payload, sizeof(payload), NULL, 0,
      &opened, &opened_length));
  EXPECT_ERR(monero_pq_open_authenticated(pair.x25519_private, pair.x25519_private_length,
      NULL, 0, signing.ed25519_public, signing.ed25519_public_length, signing.mldsa65_public,
      signing.mldsa65_public_length, payload, sizeof(payload), NULL, 0, &opened, &opened_length));

  monero_pq_free_keypair(&pair);
  monero_pq_free_signing_keypair(&signing);
  monero_pq_free_triple_keypair(&triple);
}
