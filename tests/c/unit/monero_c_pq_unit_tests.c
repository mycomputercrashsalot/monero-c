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
    "302e020100300506032b656e04220420c9cf8c18f6e2d21c5373ebdfe630183404c71332"
    "edfad6748979bc26642a06c4";

static const char* FIXTURE_MLKEM_PUBLIC =
    "662b9cd5a96538b1467a3b6475e0265d4ca3347bc7a25a961e8315cb5c5d41b58fbc296e"
    "9c2016ae7c0bbe987f6a194199823ac8dbcf61b8ab293a0c3fd9b3b6a89db4ba3364420d"
    "c2f57bb8f450dc56674b342b134b6da24481735ac19a535873002cb1838869087cc80105"
    "df4b488de50d6136678f2a801ee930147464135833bfdaa52b577bb098848ce2c3c43506"
    "dab73c2d44927a843cef5965de9c44b5da277d1194c8f7a1eabba40f7a120250a9975519"
    "524439614222ba582ec850254647b18c804c023282fe6b7516b40714cb9c37e8c70c8577"
    "7295101ab63c21496647ca111e8107e6973ebc52c0241555f19cb4f661ae510a8b07cb08"
    "ceea253cc6674f657116714000f1a77d73144d4428d76a4ec918ac4985c7d1c9cfbf0a17"
    "0d1945a5bc1be0d3bb76eac3235646a3c9ce45030a53b0c3d139008f8a1464e30706abc5"
    "d137692862ba50832641b668f166940232a02d2a77034a3ee664a71a1a4adcb77caa0926"
    "8a4337ea1961926734c614bd50d327c7fcb87db0a9326195d56086b913402b222c17acb3"
    "e9a870ebd7aa4032a74a2041eda841ed86c2ba036d335a9ed7894b9eb644bf701f9cdb0f"
    "517045c2e17d3b49c562a199dc48c6c9b43c08340199e137a3ab05aa2bb4214293ed6514"
    "980bba6c8a4743079fb441a21284a338809c5c9ac292c57d35740d53e56fdd36ca667426"
    "3f5651cc50a3eabc96ba0bb921216079215e29e9a795910dd6e2168374204ff3c723a240"
    "8ac052a7cb90c13b36e1324a30b4183f127acd2b8fc17a580c165782dab028b1555c0a71"
    "5122b4e2fa1b3bb9a86654cad0eb80cf77c4e1822136482482538ea0b1953bfc05c17bcf"
    "4605b91bbb5953bc5bb507a22ae21116ea9872e2bba4aa9a6461566de4c04f797a5f4553"
    "f9c8ab5ae7c8f5837bd5a941d9357a9560981471785ce69a6147209c00539ec827aad646"
    "b6654991e60511921de8695d70192085b9c63b7a86a675418ed7a8157003ea0c3f7fc1c1"
    "0f57bb9e057d9f9cb3163a7305c244cc70360a2b29f460b27e7418ca5c5495f2af18953c"
    "0a577a721a713cb92779d53d4a711326235e569738a274aaca233fa15870b57a16c7658a"
    "2e45878dca937a1b6ebe40c1cbc97eeac433979071b898a6e8dc2358a8b416e9bb0f9728"
    "a6e06ad187477c4a6b8f20b3b18aaf5073497a88cd27828de1a6ab0f9b2bbb93249b561a"
    "aa27bbd43c9e96f361dd0aa2aa4c4d487b2b99a076c8d743152a7ebf5186a3b3324bb1b0"
    "8ad16090fbc1e4e634fd0a74111139f00535de64c484c545004131680702d5505745777f"
    "4712c20c88782cf0523b27654a91c8dec6275c19ab6e19b744c49e30827cb16b524eb924"
    "39d71df4a9b1cd86a009d4c8a4a84ac31223c9e905b523cffe7c300cb2ce7d54ad7c2090"
    "ea540f0db5022cf052c4e8a73ca75b707c5eac831ed6809f0f4ca089a35ff738cd2d7ca7"
    "31db79195b157c1a4e760a931e933b41b48aa18a116e308ae22c512787cbc14149cc70c6"
    "1771b775c76104f518e6b3be1485145eebc723344b62368fe806320fb5a291c0462bd247"
    "c2392bddd0bae03a794698a5fda86f4a256ba088afd9dac93739a4400384d6eba25bb190"
    "9724658abaa2e8f1bd673a91043a1cd843fe96570fd35ab6619e49b607dc6b56";

static const char* FIXTURE_MLKEM_PRIVATE =
    "f4e66bc14345813466a7e516152805251477825b6c00d38ce74ac371145ef844b51d668a"
    "b9d4679e943b4e7c245834961b99103668059ed38171551d66469e925962ac0a316f06c0"
    "83689829f486c4c5ae6162669413c990190a9c8477b2e4280174708b827d213c5cefb073"
    "0e07b8ffdb795c6c6e884152d3c50f86628f33e47f981b6435442886d538cc871cc63b01"
    "c2962f5b872766bc943701ce230630f99666caf8ce75122292d3b547a4607b20825b484c"
    "a20470005a7438c991ecbb32aa1b642849adce371b412ba4be3b08f544a6699b0e69a976"
    "d5e1be19e0a4d86578b6b3825127bd66e78f3e1004d7393529fb04f9222a61634ff72a32"
    "7ee7a4a7621883c7996e6928a9f31c362a5e6fc0a73e7620bf5c2fb111cf85cbc681d5b5"
    "2149a44f37365928081bab29d28114709a69798b70a2a136d3b441cd1799317b2b0eba72"
    "12a24eee186e28312b50d07387f466bdfc677af5cd64d9a8be92177c7360fda60a13981a"
    "1c52337976963f879c6f11bf25c34c2c889674c877336021f32164de7b3897da13dc31b9"
    "1ea23ae62469c2010fec83b237b4c2dcf49aa5eca68789c2426b88d1abc432b97ed70023"
    "c5b952821650bbb7882d91454183468a24b91b2c26bd837d6c228d550619536a472a5544"
    "49f13b5d95922e303fcb4b9c1db7bcc806aea5e053bab38830478958a0ad5e09c5ba180d"
    "d6676787fa0c81d79b473b54dc753d03ec84679bafc6c7ce6aa3944be14e2c5674799b49"
    "461ab96b5879d1d228c2f4b5c02c6c9d4a12f4f7c57686370c699a7a7713bfc26243c793"
    "0a8874de31b5c31a383d10bbdf57c9bb40cfa530ae0fe111a7b4889b3acaa11c6a4a54c3"
    "5b6cce38c88f807b29377647f3aacc2b138c6ca898e0f2b835296fb96c183e0763a682cb"
    "0e3b67dea828e8d31b2f532070f62519c9750da42f05883d67908e3dc24987660b698639"
    "a53042ef9552a4e1c72eeb82eb30cefd29c2b1540f02f705f755815013760ff0acd73a0c"
    "37d692794694264a5b087c45813a1f8314242892a611ba4e340b2ce60b5e14191f096194"
    "4b93627337bd68568c7de2996597cbe482c431405ad95acfec0c1bcad4b10df84b087b1b"
    "46db0d87746245b46d6a52ad31730ab9019cab71c93bb44aeff5c016d20a7a9716afba5a"
    "ff59287da38239d2cf9683103a5c6d900c4488914ef271866e74c99afa6842cc5f282ac5"
    "64623d903c92520cc72bf0103f2bbe59b67a06d357284c870586c374970c1c64403fb24c"
    "12696f69c48df3f84695a08552e58f8d56be8bb3064be40b0d3001ec81bcda679d2bdc73"
    "780206d85676b99a13f33713924c6bb82bc35ec281037b2360874571378ad825a5887144"
    "7c815b058040c7b21e023950a4d139cf7919567111ec308bb8e1c2d772a5e161680318ab"
    "8cf640273ab06c58bc6913117437aac9aa734fea851621b217e736cbd3cb76094be12807"
    "e1686310084bede00938f02da38070e825ba1dc1cea32812d292c139752adad72933d303"
    "7890a2b35172c489b2043229aa2a0b9b9257f4eb5545da0ef007cb7f1a19dfccc9f3da96"
    "b9019cd20aaca0b83044dc3187399c6945a646c0071d588ebc9802a1cc73ded0cc0e4537"
    "662b9cd5a96538b1467a3b6475e0265d4ca3347bc7a25a961e8315cb5c5d41b58fbc296e"
    "9c2016ae7c0bbe987f6a194199823ac8dbcf61b8ab293a0c3fd9b3b6a89db4ba3364420d"
    "c2f57bb8f450dc56674b342b134b6da24481735ac19a535873002cb1838869087cc80105"
    "df4b488de50d6136678f2a801ee930147464135833bfdaa52b577bb098848ce2c3c43506"
    "dab73c2d44927a843cef5965de9c44b5da277d1194c8f7a1eabba40f7a120250a9975519"
    "524439614222ba582ec850254647b18c804c023282fe6b7516b40714cb9c37e8c70c8577"
    "7295101ab63c21496647ca111e8107e6973ebc52c0241555f19cb4f661ae510a8b07cb08"
    "ceea253cc6674f657116714000f1a77d73144d4428d76a4ec918ac4985c7d1c9cfbf0a17"
    "0d1945a5bc1be0d3bb76eac3235646a3c9ce45030a53b0c3d139008f8a1464e30706abc5"
    "d137692862ba50832641b668f166940232a02d2a77034a3ee664a71a1a4adcb77caa0926"
    "8a4337ea1961926734c614bd50d327c7fcb87db0a9326195d56086b913402b222c17acb3"
    "e9a870ebd7aa4032a74a2041eda841ed86c2ba036d335a9ed7894b9eb644bf701f9cdb0f"
    "517045c2e17d3b49c562a199dc48c6c9b43c08340199e137a3ab05aa2bb4214293ed6514"
    "980bba6c8a4743079fb441a21284a338809c5c9ac292c57d35740d53e56fdd36ca667426"
    "3f5651cc50a3eabc96ba0bb921216079215e29e9a795910dd6e2168374204ff3c723a240"
    "8ac052a7cb90c13b36e1324a30b4183f127acd2b8fc17a580c165782dab028b1555c0a71"
    "5122b4e2fa1b3bb9a86654cad0eb80cf77c4e1822136482482538ea0b1953bfc05c17bcf"
    "4605b91bbb5953bc5bb507a22ae21116ea9872e2bba4aa9a6461566de4c04f797a5f4553"
    "f9c8ab5ae7c8f5837bd5a941d9357a9560981471785ce69a6147209c00539ec827aad646"
    "b6654991e60511921de8695d70192085b9c63b7a86a675418ed7a8157003ea0c3f7fc1c1"
    "0f57bb9e057d9f9cb3163a7305c244cc70360a2b29f460b27e7418ca5c5495f2af18953c"
    "0a577a721a713cb92779d53d4a711326235e569738a274aaca233fa15870b57a16c7658a"
    "2e45878dca937a1b6ebe40c1cbc97eeac433979071b898a6e8dc2358a8b416e9bb0f9728"
    "a6e06ad187477c4a6b8f20b3b18aaf5073497a88cd27828de1a6ab0f9b2bbb93249b561a"
    "aa27bbd43c9e96f361dd0aa2aa4c4d487b2b99a076c8d743152a7ebf5186a3b3324bb1b0"
    "8ad16090fbc1e4e634fd0a74111139f00535de64c484c545004131680702d5505745777f"
    "4712c20c88782cf0523b27654a91c8dec6275c19ab6e19b744c49e30827cb16b524eb924"
    "39d71df4a9b1cd86a009d4c8a4a84ac31223c9e905b523cffe7c300cb2ce7d54ad7c2090"
    "ea540f0db5022cf052c4e8a73ca75b707c5eac831ed6809f0f4ca089a35ff738cd2d7ca7"
    "31db79195b157c1a4e760a931e933b41b48aa18a116e308ae22c512787cbc14149cc70c6"
    "1771b775c76104f518e6b3be1485145eebc723344b62368fe806320fb5a291c0462bd247"
    "c2392bddd0bae03a794698a5fda86f4a256ba088afd9dac93739a4400384d6eba25bb190"
    "9724658abaa2e8f1bd673a91043a1cd843fe96570fd35ab6619e49b607dc6b567ad1d645"
    "a80ade5b1212f094dfa8435a91913d7fcaee3a703a8531c6b337fa93a7b4c1cedbe8f502"
    "0f1c293643505d6a7784919eabb8c5d2dfecf90613202d3a";

static const char* FIXTURE_X25519_PUBLIC =
    "302a300506032b656e03210032151330e7f41dd6ccdcb15eae710820b5d830670ae3406c"
    "db6222fa44d3192a";

static const char* FIXTURE_ENVELOPE =
    "010000002c302a300506032b656e03210054fadbc1a3830bbc2cec76c596557bd3d01ec2"
    "14af2b03826289019ec483b2530000044097f1c1121f63603aec6857fc0ec37f288bea04"
    "90a16c933c109076413cdf8eefa0b986ba5cfb7b0c78b6c3fbc3669b763e9d6da5533183"
    "aa596326de594c8523350ef9931ab4653e546b45bde74d68a73634e0dc4918cab7bca062"
    "299c87ba8d8fdba7f6e6dfd455904a04ccaa312a40578f1f42bcb439b6e921d801f113ba"
    "f065734fd1851dd18ab22cd81e3c6e6b700be45aaa4f43b0493d3b9139d8eb8724bace84"
    "55c60c3677f495c76ad52c74a403f738ea8ba26c30b57ed5242609fc3d31f2a3b322f8c1"
    "4064ec516feef687213013eab18284f4f9b45923870c0c18b188282efaf69f21ae535cad"
    "99145e0fedd0b1da0ac993fe10155702596657b6234719af2a65a53a6eea388cf957ee05"
    "2918f5a6a8e9d26f068650eddce3b347ab26a61f9e251e911362396f85ff46e86f611bfa"
    "bb9da4d2db3e7fc560e7d0e7bd6a7b298419319d8c5f4b4869b03d9f89864e32eeb77a9d"
    "30523a617ca8f76ed4302e919aa771a0919cc8a87c852f577ccede248deb89f44fdc0831"
    "af5497f337c01a6335c0ed7a849d81751645e48b9d4f4f5c50545fe045baa8aa22f9a9e4"
    "5cac46a568da8f944b1f72c22176e9741d34c6412216194140844fdf4816ca722d87ac25"
    "f5955a6a96c91b3841007e2a9f2cc41bbd6791c5012918c3d3dec40454efd7f5d532035f"
    "5d5b5e667099c54b37442f348fe019f1473f7d379df5a38afeac01a5248d568845667d40"
    "78b516f4da03970816e51afcb091ab1a941f5e6baa068ca16c7fc26fa03a29831e4891a5"
    "7c32bf66572780383d2b76bb22c64d8a1e500f9844088f70776771955a7232c10bbc26ec"
    "91b879ec45abc9a1b5a52f9f469cc45e73ee7165adcf3d1f40015ecc66104488a83c4243"
    "ae0a99061a1192147ca27a8a6c9f4163fae272ea32093d067eafa43465c9b4b476546bc3"
    "1906e07c09d07efa482cd741b12361da8dd4be1e33760ca89603f00b3c26b7ada283edce"
    "da357257751ef130abe9267c845d3e123e09b23621b5c0596a0abfb56d784121e9cc0cc0"
    "b11abe37aef06085d5357481bcad00901d2a0973f25b35f462b6fa2d753d14112a09eb38"
    "b685a5079959d5fbde5a584e5564accbbaa4a79b2fce4ef3843e619f0885172cb6d9769f"
    "e31cd38f9394fc7fd477808294aca71a796d05182085c7a4bc02d5d20fb5a4f31d850659"
    "06fcab516f44f06df507df74c482be95d2bad1deea7e57f7ad02e3e4b588bc73d29a2c14"
    "ae5537dfcee2d45fe604a6263c946dea39930371570a7ff7b117567d9786b659fa6b5a69"
    "e64f4ecdff826dd73b83722a7ee4b06dcb280ee0a5cd08019962878ecfd0626051108c8f"
    "b13d898b115b02578b0845bf87bdd5e3bc07830c6562136846732885f2f2863a3be45b15"
    "bd0f750c77cae25b305ef900f54d381e4a345749ba8f359a2e644a38b59117e17f48de39"
    "c9f2df6cd0f7fafd1d759372736755b9de6b5fc0ffab2e76943551ae2b33e0c7d200556a"
    "0e7b48d1dbbe7832496cc55c01079a0bce171d7a6c9960ea1a0000000c29ae888ea2d831"
    "690f773634000000439f10596a209e5c49c61822b21aad3d25c7d6a522f754d2912b19cc"
    "cd2b3347715e84c82f21bd390efe079460511c6433748c84c11cb0b63b30d70dce0843e3"
    "1eca7e40";
// the envelope that the RUST implementation of the conformance program sealed with the
// fixture's key pair, which this reader must open to the same payload: the third voice of the
// differential, whose code base shares nothing with BouncyCastle or PQClean
static const char* RUST_ENVELOPE =
    "010000002c302a300506032b656e032100089c199c69cb76774b1b0e48dee80a6a27"
    "86bb29cf10c77da041eaa4e73d92300000044005698df79489ccdffadfa488bbb50f"
    "300780a13b40530aa91ed572a3b9693c689be1c53e749c1a2040c8b67124bc0f7926"
    "7b07e98729c4df1d9d3bba4f7ea03535c34a6ab1f5221f27ae07f21cf77c00e19d07"
    "83ebe6cfe3dfdd7cf0a1365ec6ffae28254adf11d08b56e4e6ee587ed045f7ba5b73"
    "3369671bb8326472565832cd9e8d0dd267e4dcab61710e2797d4ff108c439bcb99ba"
    "154838a63e8f6b5b9e10919ca6b7a6ed3848b88ac5911c48864c87e353fb7ee9a3b2"
    "5d4387cf6b10d17f5a936ee6962570411e3c7165987bffa37acbb557ef3726e583a9"
    "fad4ba315c333a7600633abb25dbb8f26955c81162ae5f9c0d55cf6019fa4ab39cd1"
    "ac70510e2a0338e0379d0efbce67e29714ff29f9a78bee5bc10b79e930751ae16dff"
    "9d8f1c036446267648b0eaf6ef0066b38de82c487235dc488eee8976e512e8102d70"
    "1a9bb4dd6ab47e0fded649a182ea2a13f7541f2fc92d2178c4ef27e1558aeab3fd5d"
    "6fd573f0e7f5fc94d4d2b0a700c2030f2579ac0109a556fdc8e07439156bd7982c07"
    "13ac59a1c36e2e1305585cc80d0da1ac13f87dca33e165ac8adf0f96b99d2111e842"
    "a358a824b39f15328dd982fd963e974780cc4950b3097c2dfb55455fff05228fdae8"
    "7707a396d39c99a7da793ef14a6d140d64805f7915eda607b91961128d2fda0cb857"
    "00d7dc3ada8724a7a254ad8b31d878421995866f11ba49ff9c9371d055d1e3c88286"
    "46968ea1e2679f8b1a863ea374b7fbb444cfbb5a27251e3f207c58c06d6c2ecf0bcb"
    "e404151f6a334fd07adb8e2bcd4a14a60c91ca855510325c8dc2b2494d4b6c7ce911"
    "e13bda24b7b99e8978a519b1b29be1f1e84da2b9972498bc6f819568273773261220"
    "b7b7691ca81f1ea21027dae90628c88482f175edeab59caad6cc50c30eba003d6077"
    "f49e3f8aeda424cface734b29bfa5062d93a2cc4e713c4c1ece0cd4a4c9b491dfccc"
    "caae475f5537af5d14998a013650ed578fd5baeb33be6038602a6f4c1f8c00a2fbd2"
    "f564c223a1f0d7d30e1c1a523a0168454cbcb3ed7228f117417f70b4a447c43a04bb"
    "96c6aa0edd35aca9c79ccf378d17de506a388151f1ed6e57ad4061061b732dc8233d"
    "cc5b8b7f3bb18f1c5b2e525b59af4e20a9fae829e0779b0116e87a7cc4492e7c80e8"
    "f402a2c239962ed61b01509588f78f1a32b8083816f47c3747b5447e487867cc297e"
    "a443d84e8e1a4635ade7e0973f722bbaf5d45a92a450d83ac536358c109499880eb8"
    "e59524eef9a79683557d688f676630684d0e4f324d60c2cbc67def8f9eef8d92238d"
    "a720d366deee73a685c0476e1909de794d0d39831dd105017aa9f38e581bce78d119"
    "394bd33de4e65e1682679b4a556e5524f44c0f1b97817755a3ea41615f41bd3f4424"
    "16d95ead0e5735c313b7b7d06da81ed63f3ac7084762cffd1e4b152c19f150bdb381"
    "3cea0966eca72bfb37ae79d4473c22afed1ff6b74072944c9556cbb1370fb94c2d4e"
    "6b177f89a441480ec6d86ca2d4642167d6d2200000000c086f0939cc23962fd8730d"
    "22000000438a1eee2e225e49ac18b025097d8403d47bfc2b906ccede90120014cf2a"
    "3c9679a450b1d86d267ee0323fea4096b4dffe2c66812b09f9292aeb25c7032557cc"
    "cb337435";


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
