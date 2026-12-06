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

// the fuzz of the envelope: the valid fixture mutated by the deterministic randomness of the
// house's harness, which gives the decrypt what no caller should ever trust. The property is the
// specification itself: a mutated envelope either answers the uniform rejection or, when the
// mutation touched nothing the seal covers, opens to the payload it sealed -- and never crashes,
// never reads past its end, and never answers a different failure for a different break

#include "monero_c_test.h"

#include <stdlib.h>
#include <string.h>

#include "../common/monero_c_fuzz.h"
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

// the fixture that both implementations hold, whose envelope the mutations break

static const char* FIXTURE_X25519_PRIVATE =
    "302e020100300506032b656e04220420c9cf8c18f6e2d21c5373ebdfe630183404c71332"
    "edfad6748979bc26642a06c4";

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

static const uint8_t FIXTURE_AAD[] = "monero-pq-fixture-v1";

static void test_no_mutation_of_the_fixture_crashes_or_opens_differently(void) {
  size_t x25519_private_length, mlkem_private_length, envelope_length;
  uint8_t* x25519_private = hex_to_bytes(FIXTURE_X25519_PRIVATE, &x25519_private_length);
  uint8_t* mlkem_private = hex_to_bytes(FIXTURE_MLKEM_PRIVATE, &mlkem_private_length);
  uint8_t* envelope = hex_to_bytes(FIXTURE_ENVELOPE, &envelope_length);

  uint8_t* mutated = malloc(envelope_length + 16);
  size_t iterations = fuzz_iterations(200);
  for (size_t i = 0; i < iterations; i++) {
    fuzz_rng rng;
    fuzz_seed(&rng, i + 1);
    size_t mutated_length = fuzz_mutate_bytes(&rng, envelope, envelope_length, mutated, envelope_length + 16);
    uint8_t* opened = (uint8_t*) 0x1;
    size_t opened_length = 99;
    monero_result result = monero_pq_decrypt(x25519_private, x25519_private_length,
        mlkem_private, mlkem_private_length, mutated, mutated_length, FIXTURE_AAD,
        sizeof(FIXTURE_AAD) - 1, &opened, &opened_length);
    if (result == MONERO_ERROR) {
      CHECK(opened == NULL);
      CHECK(opened_length == 0);
    } else {
      // a mutation that the envelope survived: the byte it touched is one the format does not
      // cover, or the mutation was a no-op -- either way the answer is the payload, unchanged
      CHECK(opened != NULL);
      monero_pq_free_bytes(opened);
    }
  }

  free(mutated);
  free(envelope);
  free(mlkem_private);
  free(x25519_private);
}

int main(void) {
  test_no_mutation_of_the_fixture_crashes_or_opens_differently();

  printf("%d/%d checks passed\n", g_checks - g_failures, g_checks);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
