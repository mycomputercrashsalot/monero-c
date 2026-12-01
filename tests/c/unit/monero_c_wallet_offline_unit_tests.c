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

#include "monero_c_test.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// full wallet methods that need no daemon. Each test creates a wallet from the public test seed
// of monero-python's config.ini in the working directory and removes its files. Methods that full
// wallets don't support are checked as errors

#define MAINNET MONERO_UTILS_NETWORK_MAINNET
#define PASSWORD "password"
#define SEED "vortex degrees outbreak teeming gimmick school rounded tonic observant injury leech ought problems ahead upcoming ledge textbook cigar atrium trash dunes eavesdrop dullness evolved vortex"
#define ADDRESS "48W9YHwPzRz9aPTeXCA6kmSpW6HsvmWx578jj3of2gT3JwZzwTf33amESBoNDkL6SVK34Q2HTKqgYbGyE1hBws3wCrcBDR2"
#define SUBADDRESS "8ACn8f66cT5G7SWn3NuDP8Tm8JjG4PUiSjQJji9puDXcTXPhBgj3FKDiL4kCKvLWg416ifbdFzzrxC6t3E9MxixSDoYNL1Y"
#define PUBLIC_VIEW_KEY "42e465bdcd00de50516f1c7049bbe26bd3c11195e8dae5cceb38bad92d484269"
#define PUBLIC_SPEND_KEY "b58d33a1dac23d334539cbed3657b69a5c967d6860357e24ab4d11899a312a6b"
#define KEY_IMAGE "0000000000000000000000000000000000000000000000000000000000000000"
#define TX_HASH "1111111111111111111111111111111111111111111111111111111111111111"
#define OTHER_TX_HASH "2222222222222222222222222222222222222222222222222222222222222222"

static monero_wallet* create_test_wallet(const char* path) {
  monero_wallet* wallet = NULL;
  remove_files(path);
  EXPECT_OK(monero_wallet_create_from_seed(path, PASSWORD, MAINNET, SEED, NULL, 0, NULL, &wallet));
  CHECK(wallet != NULL);
  return wallet;
}

static int contains(const char* json, const char* fragment) {
  return json != NULL && strstr(json, fragment) != NULL;
}

// a wallet that doesn't sync gets no block, so the wait ends at the timeout and says so. The timeout has limits, and a wallet that is closed refuses
static void test_wait_for_next_block_timeout(void) {
  const char* path = "monero_c_wallet_offline_wait";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  uint64_t height = 7;
  bool timed_out = false;
  EXPECT_OK(monero_wallet_wait_for_next_block_timeout(wallet, 100, &height, &timed_out));
  CHECK(timed_out && height == 0);

  EXPECT_ERR_MSG(monero_wallet_wait_for_next_block_timeout(wallet, 0, &height, &timed_out), "timeout_ms must be between 1 and 2147483647");
  CHECK(monero_last_error_code() == MONERO_ERROR_INVALID_ARGUMENT);
  EXPECT_ERR_MSG(monero_wallet_wait_for_next_block_timeout(wallet, 2147483648u, &height, &timed_out), "timeout_ms must be between 1 and 2147483647");
  EXPECT_ERR_MSG(monero_wallet_wait_for_next_block_timeout(NULL, 100, &height, &timed_out), "wallet must not be null");
  EXPECT_ERR_MSG(monero_wallet_wait_for_next_block_timeout(wallet, 100, NULL, &timed_out), "out_height must not be null");
  EXPECT_ERR_MSG(monero_wallet_wait_for_next_block_timeout(wallet, 100, &height, NULL), "out_timed_out must not be null");

  EXPECT_OK(monero_wallet_close(wallet, false));
  EXPECT_ERR_MSG(monero_wallet_wait_for_next_block_timeout(wallet, 100, &height, &timed_out), "Wallet is closed");

  monero_wallet_free(wallet);
  remove_files(path);
}

static void test_address_book(void) {
  const char* path = "monero_c_wallet_offline_address_book";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  uint64_t index = 1;
  EXPECT_OK(monero_wallet_add_address_book_entry(wallet, ADDRESS, "primary", &index));
  CHECK(index == 0);

  char* json = NULL;
  EXPECT_OK(monero_wallet_get_address_book_entries(wallet, NULL, 0, &json));
  CHECK(json != NULL && strncmp(json, "{\"entries\":[{", 13) == 0);
  CHECK(contains(json, "\"address\":\"" ADDRESS "\"") && contains(json, "\"description\":\"primary\""));
  monero_utils_free(json);

  // a NULL description keeps the current one
  EXPECT_OK(monero_wallet_edit_address_book_entry(wallet, 0, SUBADDRESS, NULL));
  json = NULL;
  EXPECT_OK(monero_wallet_get_address_book_entries(wallet, NULL, 0, &json));
  CHECK(contains(json, "\"address\":\"" SUBADDRESS "\"") && contains(json, "\"description\":\"primary\""));
  monero_utils_free(json);

  EXPECT_OK(monero_wallet_delete_address_book_entry(wallet, 0));
  json = NULL;
  EXPECT_OK(monero_wallet_get_address_book_entries(wallet, NULL, 0, &json));
  CHECK(json != NULL && strcmp(json, "{\"entries\":[]}") == 0);
  monero_utils_free(json);

  monero_wallet_free(wallet);
  remove_files(path);
}

static void test_accounts_and_subaddresses(void) {
  const char* path = "monero_c_wallet_offline_accounts";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  char* json = NULL;
  EXPECT_OK(monero_wallet_create_account(wallet, "savings", &json));
  CHECK(contains(json, "\"index\":1"));
  monero_utils_free(json);

  json = NULL;
  EXPECT_OK(monero_wallet_create_subaddress(wallet, 0, "shop", &json));
  CHECK(contains(json, "\"index\":1") && contains(json, "\"label\":\"shop\""));
  monero_utils_free(json);

  json = NULL;
  EXPECT_OK(monero_wallet_get_accounts(wallet, false, NULL, false, &json));
  CHECK(json != NULL && strncmp(json, "{\"accounts\":[{", 14) == 0);
  CHECK(contains(json, "\"index\":0") && contains(json, "\"index\":1") && !contains(json, "\"subaddresses\""));
  monero_utils_free(json);

  // the full wallet has its balances in memory, so skip_balances changes nothing
  char* skipped = NULL;
  json = NULL;
  EXPECT_OK(monero_wallet_get_accounts(wallet, true, NULL, false, &json));
  EXPECT_OK(monero_wallet_get_accounts(wallet, true, NULL, true, &skipped));
  CHECK(json != NULL && skipped != NULL && strcmp(json, skipped) == 0 && contains(json, "\"numUnspentOutputs\":"));
  monero_utils_free(json);
  monero_utils_free(skipped);
  skipped = NULL;
  json = NULL;
  EXPECT_OK(monero_wallet_get_subaddresses(wallet, 0, NULL, 0, true, &skipped));
  EXPECT_OK(monero_wallet_get_subaddresses(wallet, 0, NULL, 0, false, &json));
  CHECK(json != NULL && skipped != NULL && strcmp(json, skipped) == 0);
  monero_utils_free(json);
  monero_utils_free(skipped);

  // the full wallet has no account tags and refuses the one that it gets, the way the wallet rpc does
  json = NULL;
  EXPECT_ERR_MSG(monero_wallet_get_accounts(wallet, false, "family", false, &json), "Tag family is unregistered.");
  monero_utils_free(json);

  EXPECT_OK(monero_wallet_set_subaddress_label(wallet, 0, 1, "label2"));
  json = NULL;
  EXPECT_OK(monero_wallet_get_accounts(wallet, true, "", false, &json));
  CHECK(contains(json, "\"label\":\"label2\""));
  monero_utils_free(json);

  // the label of an account is the one of its primary address, so the account lists it
  EXPECT_OK(monero_wallet_set_account_label(wallet, 0, "main account"));
  json = NULL;
  EXPECT_OK(monero_wallet_get_accounts(wallet, true, "", false, &json));
  CHECK(contains(json, "\"label\":\"main account\""));
  monero_utils_free(json);
  EXPECT_OK(monero_wallet_set_account_label(wallet, 0, NULL));
  json = NULL;
  EXPECT_OK(monero_wallet_get_accounts(wallet, true, "", false, &json));
  CHECK(!contains(json, "main account") && contains(json, "\"label\":\"label2\""));
  monero_utils_free(json);

  json = NULL;
  EXPECT_OK(monero_wallet_get_address_index(wallet, SUBADDRESS, &json));
  CHECK(contains(json, "\"accountIndex\":0") && contains(json, "\"index\":1"));
  monero_utils_free(json);

  // empty indices return every subaddress of the account
  json = NULL;
  EXPECT_OK(monero_wallet_get_subaddresses(wallet, 0, NULL, 0, false, &json));
  CHECK(json != NULL && strncmp(json, "{\"subaddresses\":[{", 18) == 0);
  CHECK(contains(json, "\"index\":0") && contains(json, "\"index\":1"));
  monero_utils_free(json);

  // balances are zero until the wallet has outputs
  uint64_t balance = 1;
  EXPECT_OK(monero_wallet_get_account_balance(wallet, 1, &balance));
  CHECK(balance == 0);
  EXPECT_OK(monero_wallet_get_subaddress_balance(wallet, 0, 1, &balance));
  CHECK(balance == 0);
  EXPECT_OK(monero_wallet_get_account_unlocked_balance(wallet, 0, &balance));
  CHECK(balance == 0);
  EXPECT_OK(monero_wallet_get_subaddress_unlocked_balance(wallet, 0, 1, &balance));
  CHECK(balance == 0);

  // the subaddress of account 0 index 1, whose label the test set before
  uint32_t accounts[1] = {1};
  json = NULL;
  EXPECT_OK(monero_wallet_get_subaddress(wallet, 0, 1, &json));
  CHECK(contains(json, "\"label\":\"label2\""));
  monero_utils_free(json);

  // the account tag operations, which the tag filter of get_accounts reads: tag the second account,
  // label the tag, list the accounts of the tag, and take the tag off again
  EXPECT_OK(monero_wallet_tag_accounts(wallet, "family", accounts, 1));
  EXPECT_OK(monero_wallet_set_account_tag_label(wallet, "family", "Family"));
  json = NULL;
  EXPECT_OK(monero_wallet_get_account_tags(wallet, &json));
  CHECK(json != NULL && contains(json, "\"family\"") && contains(json, "\"Family\""));
  monero_utils_free(json);
  json = NULL;
  EXPECT_OK(monero_wallet_get_accounts(wallet, false, "family", false, &json));
  CHECK(contains(json, "\"index\":1") && !contains(json, "\"index\":0"));
  monero_utils_free(json);
  EXPECT_OK(monero_wallet_untag_accounts(wallet, accounts, 1));

  monero_wallet_free(wallet);
  remove_files(path);
}

static void test_change_password(void) {
  const char* path = "monero_c_wallet_offline_password";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  EXPECT_ERR_MSG(monero_wallet_change_password(wallet, "wrong", "new password"), "Invalid original password.");
  EXPECT_OK(monero_wallet_change_password(wallet, PASSWORD, "new password"));
  EXPECT_OK(monero_wallet_save(wallet));
  monero_wallet_free(wallet);

  wallet = NULL;
  EXPECT_OK(monero_wallet_open(path, "new password", MAINNET, &wallet));
  monero_wallet_free(wallet);

  wallet = NULL;
  EXPECT_ERR(monero_wallet_open(path, PASSWORD, MAINNET, &wallet));
  CHECK(wallet == NULL);

  remove_files(path);
}

static void test_attributes_and_settings(void) {
  const char* path = "monero_c_wallet_offline_settings";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  bool found = true;
  char* value = NULL;
  EXPECT_OK(monero_wallet_get_attribute(wallet, "missing", &found, &value));
  CHECK(!found && value == NULL);

  EXPECT_OK(monero_wallet_set_attribute(wallet, "key", "value \"x\""));
  EXPECT_OK(monero_wallet_get_attribute(wallet, "key", &found, &value));
  CHECK(found && value != NULL && strcmp(value, "value \"x\"") == 0);
  monero_utils_free(value);

  EXPECT_OK(monero_wallet_set_restore_height(wallet, 1234));
  uint64_t height = 0;
  EXPECT_OK(monero_wallet_get_restore_height(wallet, &height));
  CHECK(height == 1234);

  monero_tx_priority priority = MONERO_TX_PRIORITY_ELEVATED;
  EXPECT_OK(monero_wallet_get_default_fee_priority(wallet, &priority));
  CHECK(priority <= MONERO_TX_PRIORITY_ELEVATED);

  char* wallet_path = NULL;
  EXPECT_OK(monero_wallet_get_path(wallet, &wallet_path));
  CHECK(wallet_path != NULL && strcmp(wallet_path, path) == 0);
  monero_utils_free(wallet_path);

  monero_wallet_free(wallet);
  remove_files(path);
}

static void test_keys_and_version(void) {
  const char* path = "monero_c_wallet_offline_keys";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  char* key = NULL;
  EXPECT_OK(monero_wallet_get_public_view_key(wallet, &key));
  CHECK(key != NULL && strcmp(key, PUBLIC_VIEW_KEY) == 0);
  monero_utils_free(key);

  key = NULL;
  EXPECT_OK(monero_wallet_get_public_spend_key(wallet, &key));
  CHECK(key != NULL && strcmp(key, PUBLIC_SPEND_KEY) == 0);
  monero_utils_free(key);

  char* json = NULL;
  EXPECT_OK(monero_wallet_get_version(wallet, &json));
  CHECK(contains(json, "\"number\":") && contains(json, "\"isRelease\":"));
  monero_utils_free(json);

  monero_wallet_free(wallet);
  remove_files(path);
}

static void test_key_images_and_outputs(void) {
  const char* path = "monero_c_wallet_offline_outputs";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  char* json = NULL;
  EXPECT_OK(monero_wallet_export_key_images(wallet, false, &json));
  CHECK(contains(json, "\"offset\":0"));
  monero_utils_free(json);

  // a wallet that imported no outputs has no new key images, and a list is what import_key_images() takes
  json = NULL;
  EXPECT_OK(monero_wallet_get_new_key_images_from_last_import(wallet, &json));
  CHECK(json != NULL && strcmp(json, "[]") == 0);
  monero_utils_free(json);

  json = NULL;
  EXPECT_OK(monero_wallet_import_key_images(wallet, "[]", 0, &json));
  CHECK(contains(json, "\"height\":0"));
  monero_utils_free(json);

  json = NULL;
  EXPECT_ERR_MSG(monero_wallet_import_key_images(wallet, "{}", 0, &json), "key images must be a JSON array");
  CHECK(json == NULL);

  char* outputs = NULL;
  EXPECT_OK(monero_wallet_export_outputs(wallet, true, &outputs));
  CHECK(outputs != NULL && outputs[0] != '\0');
  int imported = -1;
  EXPECT_OK(monero_wallet_import_outputs(wallet, outputs, &imported));
  CHECK(imported == 0);
  monero_utils_free(outputs);
  EXPECT_ERR(monero_wallet_import_outputs(wallet, "", &imported));

  // the wallet has no output with this key image
  bool frozen = false;
  EXPECT_ERR(monero_wallet_freeze_output(wallet, KEY_IMAGE));
  EXPECT_ERR(monero_wallet_is_output_frozen(wallet, KEY_IMAGE, &frozen));
  EXPECT_ERR(monero_wallet_thaw_output(wallet, KEY_IMAGE));

  monero_wallet_free(wallet);
  remove_files(path);
}

// a JSON argument that nests too deeply fails before the parser, which would overflow the stack
static void test_json_depth_limit(void) {
  const char* path = "monero_c_wallet_offline_depth";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  const char* message = "JSON is nested deeper than 64 levels";
  char* array = nested_json(100000);
  char* object = nested_json_object(100000);
  char* at_limit = nested_json_object(64);
  char* json = POISON_PTR;

  EXPECT_ERR_MSG(monero_wallet_import_key_images(wallet, array, 0, &json), message);
  CHECK(json == NULL);
  json = POISON_PTR;
  EXPECT_ERR_MSG(monero_wallet_relay_txs_json(wallet, array, &json), message);
  CHECK(json == NULL);
  json = POISON_PTR;
  EXPECT_ERR_MSG(monero_wallet_relay_tx_json(wallet, object, &json), message);
  CHECK(json == NULL);
  EXPECT_ERR_MSG(monero_wallet_create_tx(wallet, object, &json), message);
  EXPECT_ERR_MSG(monero_wallet_create_txs(wallet, object, &json), message);
  EXPECT_ERR_MSG(monero_wallet_sweep_output(wallet, object, &json), message);
  EXPECT_ERR_MSG(monero_wallet_sweep_unlocked(wallet, object, &json), message);
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, object, &json), message);
  EXPECT_ERR_MSG(monero_wallet_get_payment_uri(wallet, object, &json), message);
  EXPECT_ERR_MSG(monero_wallet_get_txs(wallet, object, &json), message);
  EXPECT_ERR_MSG(monero_wallet_get_transfers(wallet, object, &json), message);
  EXPECT_ERR_MSG(monero_wallet_get_outputs(wallet, object, &json), message);
  monero_wallet* created = POISON_PTR;
  EXPECT_ERR_MSG(monero_wallet_create(object, &created), message);
  CHECK(created == NULL);

  // 64 levels pass the check, and are then rejected as a config or a transaction
  EXPECT_ERR(monero_wallet_create_tx(wallet, at_limit, &json));
  CHECK(strcmp(monero_last_error(), message) != 0);
  EXPECT_ERR(monero_wallet_relay_tx_json(wallet, at_limit, &json));
  CHECK(strcmp(monero_last_error(), message) != 0);

  free(array);
  free(object);
  free(at_limit);
  monero_wallet_free(wallet);
  remove_files(path);
}

// a query that fails to read after its transfer, input or output query was read has them point at the query, and nothing frees them
// unless the binding does. LeakSanitizer fails the run if they stay
static void test_malformed_queries_free_what_they_built(void) {
  const char* path = "monero_c_wallet_offline_queries";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  const char* tx_queries[] = {
    "{\"transferQuery\":{\"isIncoming\":true},\"isConfirmed\":\"x\"}",
    "{\"inputQuery\":{\"isSpent\":true},\"outputQuery\":{\"isFrozen\":\"x\"}}",
    "{\"outputQuery\":{\"isSpent\":true},\"height\":\"x\"}",
    "{\"transferQuery\":{\"isIncoming\":true},\"inputQuery\":{\"isSpent\":true},\"outputQuery\":{\"isSpent\":true},\"minHeight\":\"x\"}",
    "{\"inputQuery\":{\"isSpent\":true},\"block\":{\"height\":\"x\"}}",
  };
  const char* nested_queries[] = {
    "{\"txQuery\":{\"inputQuery\":{\"isSpent\":true},\"isConfirmed\":\"x\"},\"isIncoming\":true}",
    "{\"txQuery\":{\"outputQuery\":{\"isSpent\":true},\"outputQuery2\":1,\"height\":\"x\"}}",
    "{\"txQuery\":{\"transferQuery\":{\"isIncoming\":true},\"maxHeight\":\"x\"}}",
  };
  char* json = POISON_PTR;
  for (int round = 0; round < 10; round++) {
    for (size_t i = 0; i < sizeof(tx_queries) / sizeof(tx_queries[0]); i++) {
      json = POISON_PTR;
      EXPECT_ERR(monero_wallet_get_txs(wallet, tx_queries[i], &json));
      CHECK(json == NULL);
    }
    for (size_t i = 0; i < sizeof(nested_queries) / sizeof(nested_queries[0]); i++) {
      json = POISON_PTR;
      EXPECT_ERR(monero_wallet_get_transfers(wallet, nested_queries[i], &json));
      CHECK(json == NULL);
      json = POISON_PTR;
      EXPECT_ERR(monero_wallet_get_outputs(wallet, nested_queries[i], &json));
      CHECK(json == NULL);
    }
  }

  // the same queries without the mistake are read, and what they build is freed
  json = NULL;
  EXPECT_OK(monero_wallet_get_txs(wallet, "{\"transferQuery\":{\"isIncoming\":true},\"inputQuery\":{\"isSpent\":true},\"outputQuery\":{\"isSpent\":false},\"isConfirmed\":true}", &json));
  CHECK(contains(json, "{\"blocks\":[]}"));
  monero_utils_free(json);
  json = NULL;
  EXPECT_OK(monero_wallet_get_transfers(wallet, "{\"txQuery\":{\"inputQuery\":{\"isSpent\":true},\"isConfirmed\":true},\"isIncoming\":true}", &json));
  CHECK(contains(json, "{\"blocks\":[]}"));
  monero_utils_free(json);
  json = NULL;
  EXPECT_OK(monero_wallet_get_outputs(wallet, "{\"txQuery\":{\"isConfirmed\":true},\"isSpent\":false}", &json));
  CHECK(contains(json, "{\"blocks\":[]}"));
  monero_utils_free(json);

  monero_wallet_free(wallet);
  remove_files(path);
}

// the background sync waits for its period between two syncs, and with a period of 0, or one that monero-cpp can't wait for, it would
// sync again at once, over and over
static void test_sync_period(void) {
  const char* path = "monero_c_wallet_offline_period";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }
  const char* message = "period_ms must be between 1 and 2147483647";
  EXPECT_ERR_MSG(monero_wallet_start_syncing(wallet, 0), message);
  EXPECT_ERR_MSG(monero_wallet_start_syncing(wallet, 2147483648ULL), message);
  EXPECT_ERR_MSG(monero_wallet_start_syncing(wallet, UINT64_MAX), message);
  monero_wallet_free(wallet);
  remove_files(path);
}

// an array that is NULL with a nonzero count, or has a NULL element, fails with the name of the argument
static void test_null_arrays(void) {
  const char* path = "monero_c_wallet_offline_arrays";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  const char* with_null[1] = {NULL};
  const char* hashes[1] = {TX_HASH};
  char* json = POISON_PTR;

  EXPECT_ERR_MSG(monero_wallet_get_tx_notes(wallet, NULL, 1, &json), "tx_hashes must not be null");
  CHECK(json == NULL);
  json = POISON_PTR;
  EXPECT_ERR_MSG(monero_wallet_get_tx_notes(wallet, with_null, 1, &json), "tx_hashes must not contain NULL");
  CHECK(json == NULL);
  json = POISON_PTR;
  EXPECT_ERR_MSG(monero_wallet_get_address_book_entries(wallet, NULL, 1, &json), "indices must not be null");
  CHECK(json == NULL);
  json = POISON_PTR;
  EXPECT_ERR_MSG(monero_wallet_get_subaddresses(wallet, 0, NULL, 1, false, &json), "subaddress_indices must not be null");
  CHECK(json == NULL);
  EXPECT_ERR_MSG(monero_wallet_untag_accounts(wallet, NULL, 1), "account_indices must not be null");
  EXPECT_ERR_MSG(monero_wallet_set_tx_notes(wallet, NULL, hashes, 1), "tx_hashes must not be null");
  EXPECT_ERR_MSG(monero_wallet_set_tx_notes(wallet, hashes, NULL, 1), "notes must not be null");

  // arrays that pass the check are used, so the calls fail on the missing daemon
  json = POISON_PTR;
  EXPECT_ERR(monero_wallet_scan_txs(wallet, hashes, 1));
  CHECK(strstr(monero_last_error(), "must not be null") == NULL);
  EXPECT_ERR(monero_wallet_relay_txs(wallet, hashes, 1, &json));
  CHECK(strstr(monero_last_error(), "must not be null") == NULL);
  CHECK(json == NULL);

  // a zero count is valid with a NULL array
  json = NULL;
  EXPECT_OK(monero_wallet_get_tx_notes(wallet, NULL, 0, &json));
  CHECK(contains(json, "[]"));
  monero_utils_free(json);

  monero_wallet_free(wallet);
  remove_files(path);
}

static void test_tx_notes(void) {
  const char* path = "monero_c_wallet_offline_notes";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  EXPECT_OK(monero_wallet_set_tx_note(wallet, TX_HASH, "note \"a\""));
  char* note = NULL;
  EXPECT_OK(monero_wallet_get_tx_note(wallet, TX_HASH, &note));
  CHECK(note != NULL && strcmp(note, "note \"a\"") == 0);
  monero_utils_free(note);

  const char* hashes[2] = {TX_HASH, OTHER_TX_HASH};
  const char* notes[2] = {"first", "second"};
  EXPECT_OK(monero_wallet_set_tx_notes(wallet, hashes, notes, 2));
  char* json = NULL;
  EXPECT_OK(monero_wallet_get_tx_notes(wallet, hashes, 2, &json));
  CHECK(json != NULL && strcmp(json, "[\"first\",\"second\"]") == 0);
  monero_utils_free(json);

  monero_wallet_free(wallet);
  remove_files(path);
}

static void test_daemon_connection(void) {
  const char* path = "monero_c_wallet_offline_daemon";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  char* json = NULL;
  EXPECT_OK(monero_wallet_get_daemon_connection(wallet, &json));
  CHECK(json == NULL);

  bool yes = true;
  bool no = false;
  EXPECT_OK(monero_wallet_set_daemon_connection(wallet, "http://127.0.0.1:1", "", "", "", &yes, false));
  EXPECT_OK(monero_wallet_get_daemon_connection(wallet, &json));
  CHECK(contains(json, "\"uri\":\"http://127.0.0.1:1\"") && contains(json, "\"sslVerify\":false"));
  monero_utils_free(json);

  bool trusted = false;
  EXPECT_OK(monero_wallet_is_daemon_trusted(wallet, &trusted));
  CHECK(trusted);

  // false wins over a local address, and NULL leaves the choice to the address, which is loopback here
  EXPECT_OK(monero_wallet_set_daemon_connection(wallet, "http://127.0.0.1:1", "", "", "", &no, false));
  EXPECT_OK(monero_wallet_is_daemon_trusted(wallet, &trusted));
  CHECK(!trusted);
  EXPECT_OK(monero_wallet_set_daemon_connection(wallet, "http://127.0.0.1:1", "", "", "", NULL, false));
  EXPECT_OK(monero_wallet_is_daemon_trusted(wallet, &trusted));
  CHECK(trusted);

  monero_wallet_free(wallet);
  remove_files(path);
}

static void test_close(void) {
  const char* path = "monero_c_wallet_offline_close";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  // a binding closes the wallet, frees its one native listener, then frees the wallet
  monero_wallet_listener_callbacks callbacks = {sizeof(monero_wallet_listener_callbacks), NULL, NULL, NULL, NULL};
  monero_wallet_listener* listener = NULL;
  EXPECT_OK(monero_wallet_listener_create(&callbacks, &listener));
  EXPECT_OK(monero_wallet_add_listener(wallet, listener));

  bool closed = true;
  EXPECT_OK(monero_wallet_is_closed(wallet, &closed));
  CHECK(!closed);

  // a shutdown request with nothing in flight leaves the wallet open, and closing it still works, and so does asking again
  EXPECT_OK(monero_wallet_request_shutdown(wallet));
  EXPECT_OK(monero_wallet_is_closed(wallet, &closed));
  CHECK(!closed);
  EXPECT_OK(monero_wallet_close(wallet, false));
  EXPECT_OK(monero_wallet_is_closed(wallet, &closed));
  CHECK(closed);
  EXPECT_OK(monero_wallet_request_shutdown(wallet));

  monero_wallet_listener_free(listener);
  monero_wallet_free(wallet);
  remove_files(path);
}

// the methods that need a daemon fail or report no connection without one. The transactions of
// a fresh wallet are empty, and the RPC methods need an RPC wallet
static void test_daemon_surface(void) {
  const char* path = "monero_c_wallet_offline_surface";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  bool flag = true;
  EXPECT_OK(monero_wallet_is_connected_to_daemon(wallet, &flag));
  CHECK(!flag);
  char* json = NULL;
  EXPECT_ERR(monero_wallet_sync(wallet, NULL, NULL, &json));
  CHECK(json == NULL);

  // the transactions and the transfers are read through the daemon, so monero-cpp asks for a connection
  EXPECT_ERR_MSG(monero_wallet_get_txs(wallet, NULL, &json), "no connection to daemon");
  CHECK(json == NULL);
  EXPECT_ERR_MSG(monero_wallet_get_transfers(wallet, NULL, &json), "no connection to daemon");
  CHECK(json == NULL);

  // a query with a transfer, an input and an output query points to them and they point back, so the call frees it when it
  // fails. LeakSanitizer fails the run if it doesn't
  EXPECT_ERR_MSG(monero_wallet_get_txs(wallet, "{\"transferQuery\":{\"isIncoming\":true},\"inputQuery\":{\"isSpent\":true},\"outputQuery\":{\"isSpent\":false}}", &json), "no connection to daemon");
  CHECK(json == NULL);

  // the query of a transfer or of an output can hold the query of its tx in "txQuery", which monero-cpp reads from a tree rooted at a
  // block. A query of confirmed txs needs no daemon, and one that includes the pool does, and both free the queries that point to
  // each other
  EXPECT_OK(monero_wallet_get_transfers(wallet, "{\"isIncoming\":true,\"txQuery\":{\"isConfirmed\":true,\"minHeight\":5}}", &json));
  CHECK(json != NULL && strcmp(json, "{\"blocks\":[]}") == 0);
  monero_utils_free(json);
  json = NULL;
  EXPECT_OK(monero_wallet_get_outputs(wallet, "{\"isSpent\":false,\"txQuery\":{\"isLocked\":false,\"isConfirmed\":true}}", &json));
  CHECK(json != NULL && strcmp(json, "{\"blocks\":[]}") == 0);
  monero_utils_free(json);
  json = NULL;
  EXPECT_ERR_MSG(monero_wallet_get_transfers(wallet, "{\"txQuery\":{}}", &json), "no connection to daemon");
  CHECK(json == NULL);
  EXPECT_ERR_MSG(monero_wallet_get_transfers(wallet, "{\"txQuery\":5}", &json), "txQuery must be a JSON object");
  EXPECT_ERR_MSG(monero_wallet_get_outputs(wallet, "{\"txQuery\":\"x\"}", &json), "txQuery must be a JSON object");
  EXPECT_ERR_MSG(monero_wallet_get_transfers(wallet, "[]", &json), "query must be a JSON object");
  EXPECT_ERR_MSG(monero_wallet_get_outputs(wallet, "{", &json), "query must be a JSON object");
  CHECK(json == NULL);

  // a query rooted at a block, as monero-java sends it, is read as the query of its tx. A query of confirmed txs needs no daemon, and one that
  // includes the pool does, so a query that was ignored and read as the default one would fail with no connection
  EXPECT_OK(monero_wallet_get_txs(wallet, "{\"txs\":[{\"isConfirmed\":true,\"minHeight\":5}]}", &json));
  CHECK(json != NULL && strcmp(json, "{\"blocks\":[]}") == 0);
  monero_utils_free(json);
  json = NULL;
  EXPECT_OK(monero_wallet_get_transfers(wallet, "{\"txs\":[{\"isConfirmed\":true,\"transferQuery\":{\"isIncoming\":true}}]}", &json));
  CHECK(json != NULL && strcmp(json, "{\"blocks\":[]}") == 0);
  monero_utils_free(json);
  json = NULL;
  EXPECT_OK(monero_wallet_get_outputs(wallet, "{\"txs\":[{\"isLocked\":false,\"isConfirmed\":true,\"outputQuery\":{\"isSpent\":false}}]}", &json));
  CHECK(json != NULL && strcmp(json, "{\"blocks\":[]}") == 0);
  monero_utils_free(json);
  json = NULL;
  EXPECT_ERR_MSG(monero_wallet_get_txs(wallet, "{\"txs\":[{}]}", &json), "no connection to daemon");
  EXPECT_ERR_MSG(monero_wallet_get_transfers(wallet, "{\"txs\":[]}", &json), "no connection to daemon");
  // the outputs of the wallet are in its cache, so their query needs no daemon either way
  EXPECT_OK(monero_wallet_get_outputs(wallet, "{\"txs\":[{\"outputQuery\":{\"isSpent\":false}}]}", &json));
  CHECK(json != NULL && strcmp(json, "{\"blocks\":[]}") == 0);
  monero_utils_free(json);
  json = NULL;
  EXPECT_ERR_MSG(monero_wallet_get_txs(wallet, "{\"txs\":5}", &json), "txs must be a JSON array");
  EXPECT_ERR_MSG(monero_wallet_get_transfers(wallet, "{\"txs\":[5]}", &json), "txs must hold a JSON object");
  EXPECT_ERR_MSG(monero_wallet_get_outputs(wallet, "{\"txs\":[{},{}]}", &json), "the query holds 2 tx queries, and one can be used");
  CHECK(json == NULL);

  // describing a tx set reads its hex and ignores its txs, which monero-cpp can't parse when they have an outgoing transfer
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, "{\"txs\":[{\"hash\":\"00\",\"outgoingTransfer\":{}}]}", &json), "no txset provided");
  CHECK(json == NULL);
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, "{\"unsignedTxHex\":5}", &json), "unsignedTxHex must be a string");
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, "[]", &json), "tx_set must be a JSON object");
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, "{\"unsignedTxHex\":\"00\"}", &json), "failed to parse unsigned transfers: cannot load unsigned_txset");
  CHECK(json == NULL);

  // a program that has the hex describes it with no JSON, and gets the same errors as with the set
  EXPECT_ERR_MSG(monero_wallet_describe_unsigned_tx_set(wallet, "00", &json), "failed to parse unsigned transfers: cannot load unsigned_txset");
  EXPECT_ERR_MSG(monero_wallet_describe_multisig_tx_set(wallet, "00", &json), "failed to parse multisig transfers: cannot load multisig_txset");
  EXPECT_ERR_MSG(monero_wallet_describe_unsigned_tx_set(wallet, "", &json), "no txset provided");
  EXPECT_ERR_MSG(monero_wallet_describe_multisig_tx_set(wallet, "", &json), "no txset provided");
  CHECK(json == NULL);

  // what the calls that make txs return, {"txSets":[...]}, goes into the calls that relay and describe txs as it is: they find the
  // txs in the sets, so they get as far as the metadata or the hex, which the wallet then refuses for being "00"
  EXPECT_ERR_MSG(monero_wallet_relay_tx_json(wallet, "{\"metadata\":\"00\"}", &json), "Failed to parse tx metadata");
  EXPECT_ERR_MSG(monero_wallet_relay_tx_json(wallet, "{\"txs\":[{\"metadata\":\"00\"}]}", &json), "Failed to parse tx metadata");
  EXPECT_ERR_MSG(monero_wallet_relay_tx_json(wallet, "{\"txSets\":[{\"txs\":[{\"metadata\":\"00\"}]}]}", &json), "Failed to parse tx metadata");
  EXPECT_ERR_MSG(monero_wallet_relay_tx_json(wallet, "{\"txSets\":[{\"txs\":[{\"metadata\":\"00\"},{\"metadata\":\"00\"}]}]}", &json), "the JSON holds 2 txs, and one can be relayed");
  EXPECT_ERR_MSG(monero_wallet_relay_tx_json(wallet, "{\"txSets\":[]}", &json), "the JSON holds 0 txs, and one can be relayed");
  EXPECT_ERR_MSG(monero_wallet_relay_tx_json(wallet, "[{\"metadata\":\"00\"}]", &json), "tx must be a JSON object");
  EXPECT_ERR_MSG(monero_wallet_relay_txs_json(wallet, "{\"txSets\":[{\"txs\":[{\"metadata\":\"00\"}]}]}", &json), "Failed to parse tx metadata");
  EXPECT_ERR_MSG(monero_wallet_relay_txs_json(wallet, "{\"metadata\":\"00\"}", &json), "txs must be a JSON array");
  EXPECT_OK(monero_wallet_relay_txs_json(wallet, "{\"txSets\":[{\"txs\":[]}]}", &json));
  CHECK(json != NULL && strcmp(json, "[]") == 0);
  monero_utils_free(json);
  json = NULL;
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, "{\"txSets\":[{\"unsignedTxHex\":\"00\"}]}", &json), "failed to parse unsigned transfers: cannot load unsigned_txset");
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, "{\"txSets\":[{\"unsignedTxHex\":5}]}", &json), "unsignedTxHex must be a string");
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, "{\"txSets\":[]}", &json), "txSets must hold one tx set");
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, "{\"txSets\":[{},{}]}", &json), "txSets must hold one tx set");
  EXPECT_ERR_MSG(monero_wallet_describe_tx_set(wallet, "{\"txSets\":5}", &json), "txSets must hold one tx set");
  CHECK(json == NULL);

  // a fresh wallet has no outputs, so there are no blocks
  EXPECT_OK(monero_wallet_get_outputs(wallet, NULL, &json));
  CHECK(json != NULL && strcmp(json, "{\"blocks\":[]}") == 0);
  monero_utils_free(json);
  json = NULL;
  EXPECT_ERR(monero_wallet_get_txs(wallet, "[]", &json));
  CHECK(json == NULL);

  // a payment URI parses back to its destination
  char* uri = NULL;
  EXPECT_OK(monero_wallet_get_payment_uri(wallet, "{\"destinations\":[{\"address\":\"" ADDRESS "\",\"amount\":1000}]}", &uri));
  CHECK(uri != NULL && strncmp(uri, "monero:", 7) == 0);
  EXPECT_OK(monero_wallet_parse_payment_uri(wallet, uri, &json));
  CHECK(contains(json, "\"address\":\"" ADDRESS "\""));
  monero_utils_free(json);
  json = NULL;
  monero_utils_free(uri);

  // the RPC methods need an RPC wallet
  EXPECT_ERR_MSG(monero_wallet_rpc_get_connection(wallet, &json), "not an RPC wallet");
  CHECK(json == NULL);
  EXPECT_ERR_MSG(monero_wallet_rpc_stop(wallet), "not an RPC wallet");

  // only a wallet that is multisig can need an import
  bool needed = true;
  EXPECT_OK(monero_wallet_is_multisig_import_needed(wallet, &needed));
  CHECK(!needed);

  // the wallet moves to another path, and the new path is reported
  const char* moved = "monero_c_wallet_offline_moved";
  EXPECT_OK(monero_wallet_move_to(wallet, moved, PASSWORD));
  EXPECT_OK(monero_wallet_get_path(wallet, &json));
  CHECK(contains(json, moved));
  monero_utils_free(json);
  json = NULL;

  monero_wallet_free(wallet);
  remove_files(moved);
  remove_files(path);
}

// monero-cpp runs regtest as mainnet with a flag, so the network must come from the handle
static void test_regtest_network(void) {
  const char* path = "monero_c_wallet_offline_regtest";
  monero_utils_network_type network = MONERO_UTILS_NETWORK_MAINNET;
  monero_wallet* wallet = NULL;
  monero_wallet* keys = NULL;
  remove_files(path);

  EXPECT_OK(monero_wallet_create_from_seed(path, PASSWORD, MONERO_UTILS_NETWORK_REGTEST, SEED, NULL, 0, NULL, &wallet));
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_network_type(wallet, &network));
    CHECK(network == MONERO_UTILS_NETWORK_REGTEST);
    EXPECT_OK(monero_wallet_save(wallet));
    monero_wallet_free(wallet);
  }

  wallet = NULL;
  EXPECT_OK(monero_wallet_open(path, PASSWORD, MONERO_UTILS_NETWORK_REGTEST, &wallet));
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_network_type(wallet, &network));
    CHECK(network == MONERO_UTILS_NETWORK_REGTEST);
    monero_wallet_free(wallet);
  }

  EXPECT_OK(monero_wallet_keys_create_from_seed(MONERO_UTILS_NETWORK_REGTEST, SEED, NULL, NULL, &keys));
  if (keys != NULL) {
    EXPECT_OK(monero_wallet_get_network_type(keys, &network));
    CHECK(network == MONERO_UTILS_NETWORK_REGTEST);
    monero_wallet_free(keys);
  }

  remove_files(path);
}

// a new random wallet starts from an estimate of the current date, so on regtest it is set to 0, and the keys file keeps it
static void test_regtest_random_restore_height(void) {
  const char* path = "monero_c_wallet_offline_regtest_random";
  uint64_t height = 1;
  monero_wallet* wallet = NULL;
  remove_files(path);

  EXPECT_OK(monero_wallet_create_random(path, PASSWORD, MONERO_UTILS_NETWORK_REGTEST, NULL, &wallet));
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_restore_height(wallet, &height));
    CHECK(height == 0);
    monero_wallet_free(wallet);
  }

  wallet = NULL;
  height = 1;
  EXPECT_OK(monero_wallet_open(path, PASSWORD, MONERO_UTILS_NETWORK_REGTEST, &wallet));
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_restore_height(wallet, &height));
    CHECK(height == 0);
    monero_wallet_free(wallet);
  }

  // on mainnet it stays the estimate
  remove_files(path);
  wallet = NULL;
  EXPECT_OK(monero_wallet_create_random(path, PASSWORD, MAINNET, NULL, &wallet));
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_restore_height(wallet, &height));
    CHECK(height > 0);
    monero_wallet_free(wallet);
  }

  remove_files(path);
}

// true if the text of a result is the expected one. It frees the text
static int text_is(char* text, const char* expected) {
  int same = text != NULL && strcmp(text, expected) == 0;
  monero_utils_free(text);
  return same;
}

static monero_wallet* create_with_config(const char* config) {
  monero_wallet* wallet = NULL;
  EXPECT_OK(monero_wallet_create(config, &wallet));
  CHECK(wallet != NULL);
  return wallet;
}

// the creation from a config: a seed, keys or neither, with a daemon, a lookahead, and the regtest network. The calls that fail do
// it before monero-cpp allocates the wallet, since it leaks the wallet when it throws later, see TODO.md
static void test_create_from_config(void) {
  const char* path = "monero_c_wallet_offline_config";
  char config[2048];
  char view_key[128] = "";
  char spend_key[128] = "";
  char* text = NULL;
  uint64_t height = 1;
  bool flag = false;
  monero_utils_network_type network = MAINNET;
  monero_wallet* wallet = NULL;
  remove_files(path);

  // a seed gives its address, from the restore height, and the daemon is trusted since it is on this machine
  snprintf(config, sizeof(config), "{\"path\":\"%s\",\"password\":\"" PASSWORD "\",\"networkType\":0,\"seed\":\"" SEED "\",\"restoreHeight\":1234,"
           "\"server\":{\"uri\":\"http://127.0.0.1:1\",\"sslVerify\":false},\"accountLookahead\":3,\"subaddressLookahead\":5}", path);
  wallet = create_with_config(config);
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_primary_address(wallet, &text));
    CHECK(text_is(text, ADDRESS));
    EXPECT_OK(monero_wallet_get_restore_height(wallet, &height));
    CHECK(height == 1234);
    EXPECT_OK(monero_wallet_get_path(wallet, &text));
    CHECK(text_is(text, path));
    EXPECT_OK(monero_wallet_get_daemon_connection(wallet, &text));
    CHECK(contains(text, "\"uri\":\"http://127.0.0.1:1\"") && contains(text, "\"sslVerify\":false"));
    monero_utils_free(text);
    EXPECT_OK(monero_wallet_is_daemon_trusted(wallet, &flag));
    CHECK(flag);
    EXPECT_OK(monero_wallet_get_private_view_key(wallet, &text));
    CHECK(text != NULL && snprintf(view_key, sizeof(view_key), "%s", text) > 0);
    monero_utils_free(text);
    EXPECT_OK(monero_wallet_get_private_spend_key(wallet, &text));
    CHECK(text != NULL && snprintf(spend_key, sizeof(spend_key), "%s", text) > 0);
    monero_utils_free(text);
    monero_wallet_free(wallet);
  }
  remove_files(path);

  // isTrustedDaemon decides over the address, either way
  wallet = create_with_config("{\"networkType\":0,\"seed\":\"" SEED "\",\"server\":{\"uri\":\"http://127.0.0.1:1\"},\"isTrustedDaemon\":false}");
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_is_daemon_trusted(wallet, &flag));
    CHECK(!flag);
    monero_wallet_free(wallet);
  }
  wallet = create_with_config("{\"networkType\":0,\"seed\":\"" SEED "\",\"server\":{\"uri\":\"http://192.0.2.1:18081\"},\"isTrustedDaemon\":true}");
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_is_daemon_trusted(wallet, &flag));
    CHECK(flag);
    monero_wallet_free(wallet);
  }

  // the keys, with the spend key and without it
  snprintf(config, sizeof(config), "{\"networkType\":0,\"primaryAddress\":\"" ADDRESS "\",\"privateViewKey\":\"%s\",\"privateSpendKey\":\"%s\"}", view_key, spend_key);
  wallet = create_with_config(config);
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_primary_address(wallet, &text));
    CHECK(text_is(text, ADDRESS));
    EXPECT_OK(monero_wallet_is_view_only(wallet, &flag));
    CHECK(!flag);
    monero_wallet_free(wallet);
  }
  snprintf(config, sizeof(config), "{\"networkType\":0,\"primaryAddress\":\"" ADDRESS "\",\"privateViewKey\":\"%s\"}", view_key);
  wallet = create_with_config(config);
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_primary_address(wallet, &text));
    CHECK(text_is(text, ADDRESS));
    EXPECT_OK(monero_wallet_is_view_only(wallet, &flag));
    CHECK(flag);
    monero_wallet_free(wallet);
  }

  // a new seed, in the language of the config. The members that are null are not set, the seed and the server among them
  snprintf(config, sizeof(config), "{\"path\":\"%s\",\"networkType\":0,\"language\":\"Spanish\",\"seed\":null,\"restoreHeight\":null,\"server\":null,\"password\":null}", path);
  wallet = create_with_config(config);
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_seed_language(wallet, &text));
    CHECK(text_is(text, "Spanish"));
    EXPECT_OK(monero_wallet_get_restore_height(wallet, &height));
    CHECK(height > 0);
    monero_wallet_free(wallet);
  }
  remove_files(path);

  // network type 3 is regtest, which monero-cpp takes as mainnet with a flag, in memory or not. A new wallet there scans from 0
  snprintf(config, sizeof(config), "{\"path\":\"%s\",\"password\":\"" PASSWORD "\",\"networkType\":3}", path);
  wallet = create_with_config(config);
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_network_type(wallet, &network));
    CHECK(network == MONERO_UTILS_NETWORK_REGTEST);
    monero_wallet_free(wallet);
    wallet = NULL;
    EXPECT_OK(monero_wallet_open(path, PASSWORD, MONERO_UTILS_NETWORK_REGTEST, &wallet));
    if (wallet != NULL) {
      EXPECT_OK(monero_wallet_get_restore_height(wallet, &height));
      CHECK(height == 0);
      monero_wallet_free(wallet);
    }
  }
  remove_files(path);
  wallet = create_with_config("{\"networkType\":3,\"regtest\":false}");
  if (wallet != NULL) {
    EXPECT_OK(monero_wallet_get_network_type(wallet, &network));
    CHECK(network == MONERO_UTILS_NETWORK_REGTEST);
    EXPECT_OK(monero_wallet_get_restore_height(wallet, &height));
    CHECK(height == 0);
    monero_wallet_free(wallet);
  }

  // what a config can't have
  EXPECT_ERR_MSG(monero_wallet_create("{}", &wallet), "Must provide wallet network type");
  CHECK(wallet == NULL);
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":null}", &wallet), "Must provide wallet network type");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":4}", &wallet), "unknown network type");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":\"mainnet\"}", &wallet), "unknown network type");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":1,\"regtest\":true}", &wallet), "Network type must be mainnet when using regtest option");
  EXPECT_ERR_MSG(monero_wallet_create("[]", &wallet), "config must be a JSON object");
  EXPECT_ERR_MSG(monero_wallet_create("{", &wallet), "config must be a JSON object");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":0,\"server\":\"http://127.0.0.1:1\"}", &wallet), "server must be a JSON object");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":0,\"language\":\"Klingon\"}", &wallet), "Unknown language: Klingon");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":0,\"seed\":\"not a mnemonic\"}", &wallet), "Invalid mnemonic");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":0,\"seed\":\"" SEED "\",\"primaryAddress\":\"" ADDRESS "\"}", &wallet), "Wallet may be initialized with a seed or keys but not both");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":0,\"accountLookahead\":3}", &wallet), "No subaddress lookahead provided with account lookahead");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":0,\"subaddressLookahead\":3}", &wallet), "No account lookahead provided with subaddress lookahead");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":0,\"restoreHeight\":10}", &wallet), "Cannot specify restore height when creating random wallet");
  EXPECT_ERR_MSG(monero_wallet_create("{\"networkType\":0,\"seedOffset\":\"offset\"}", &wallet), "Cannot specify seed offset when creating random wallet");
  CHECK(wallet == NULL);

  remove_files(path);
}

// one listener can be on one wallet at a time, so it can't join a second wallet
static void test_listener_one_wallet(void) {
  const char* path_a = "monero_c_wallet_offline_listener_a";
  const char* path_b = "monero_c_wallet_offline_listener_b";
  monero_wallet* a = create_test_wallet(path_a);
  monero_wallet* b = create_test_wallet(path_b);
  monero_wallet_listener_callbacks callbacks = {sizeof(monero_wallet_listener_callbacks), NULL, NULL, NULL, NULL};
  monero_wallet_listener* listener = NULL;
  EXPECT_OK(monero_wallet_listener_create(&callbacks, &listener));

  if (a != NULL && b != NULL && listener != NULL) {
    EXPECT_OK(monero_wallet_add_listener(a, listener));
    EXPECT_ERR_MSG(monero_wallet_add_listener(b, listener), "listener is already registered with another wallet");
    EXPECT_OK(monero_wallet_remove_listener(a, listener));
    EXPECT_OK(monero_wallet_add_listener(b, listener));
    EXPECT_OK(monero_wallet_remove_listener(b, listener));
  }

  if (listener != NULL) monero_wallet_listener_free(listener);
  monero_wallet_free(a);
  monero_wallet_free(b);
  remove_files(path_a);
  remove_files(path_b);
}

// the keys file and the cache file in memory: a wallet opens from the two buffers as the one on disk does, and the keys of a view-only
// wallet open a view-only one. The cache is the one that has the address book, and it can be left out. The wallet has no files, so saving it does nothing
static void test_wallet_files_in_memory(void) {
  const char* path = "monero_c_wallet_offline_buffers";
  monero_wallet* wallet = create_test_wallet(path);
  if (wallet == NULL) {
    remove_files(path);
    return;
  }

  uint64_t index = 1;
  EXPECT_OK(monero_wallet_add_address_book_entry(wallet, ADDRESS, "in the cache", &index));

  uint8_t* keys = NULL;
  size_t keys_len = 0;
  uint8_t* cache = NULL;
  size_t cache_len = 0;
  EXPECT_OK(monero_wallet_get_keys_file_buffer(wallet, PASSWORD, false, &keys, &keys_len));
  EXPECT_OK(monero_wallet_get_cache_file_buffer(wallet, &cache, &cache_len));
  CHECK(keys != NULL && keys_len > 0 && cache != NULL && cache_len > 0);

  monero_wallet* opened = NULL;
  char* text = NULL;
  bool flag = true;
  EXPECT_OK(monero_wallet_open_data(PASSWORD, MAINNET, keys, keys_len, cache, cache_len, &opened));
  CHECK(opened != NULL);
  EXPECT_OK(monero_wallet_get_primary_address(opened, &text));
  CHECK(text != NULL && strcmp(text, ADDRESS) == 0);
  monero_utils_free(text);
  text = NULL;
  EXPECT_OK(monero_wallet_get_seed(opened, &text));
  CHECK(text != NULL && strcmp(text, SEED) == 0);
  monero_utils_free_secret(text);
  text = NULL;
  EXPECT_OK(monero_wallet_is_view_only(opened, &flag));
  CHECK(!flag);
  EXPECT_OK(monero_wallet_get_address_book_entries(opened, NULL, 0, &text));
  CHECK(contains(text, "\"description\":\"in the cache\""));
  monero_utils_free(text);
  text = NULL;
  EXPECT_OK(monero_wallet_save(opened));
  monero_wallet_free(opened);

  // without the cache the wallet has the keys and none of what it kept
  opened = NULL;
  EXPECT_OK(monero_wallet_open_data(PASSWORD, MAINNET, keys, keys_len, NULL, 0, &opened));
  EXPECT_OK(monero_wallet_get_address_book_entries(opened, NULL, 0, &text));
  CHECK(text != NULL && strcmp(text, "{\"entries\":[]}") == 0);
  monero_utils_free(text);
  text = NULL;
  monero_wallet_free(opened);

  // the wrong password, an empty keys file and a cache without its length are refused, and the outputs are reset
  opened = NULL;
  EXPECT_ERR(monero_wallet_open_data("wrong", MAINNET, keys, keys_len, cache, cache_len, &opened));
  CHECK(opened == NULL);
  EXPECT_ERR(monero_wallet_open_data(PASSWORD, MAINNET, keys, 0, cache, cache_len, &opened));
  CHECK(monero_last_error_code() == MONERO_ERROR_INVALID_ARGUMENT && opened == NULL);
  EXPECT_ERR(monero_wallet_open_data(PASSWORD, MAINNET, keys, keys_len, NULL, 1, &opened));
  CHECK(monero_last_error_code() == MONERO_ERROR_INVALID_ARGUMENT && opened == NULL);
  EXPECT_ERR(monero_wallet_open_data(PASSWORD, MAINNET, cache, cache_len, NULL, 0, &opened));
  CHECK(opened == NULL);
  monero_utils_free(keys);
  monero_utils_free(cache);

  // the password of the export is the one of the wallet, and the view-only keys open a wallet that has no spend key, with the same address
  keys = NULL;
  EXPECT_ERR(monero_wallet_get_keys_file_buffer(wallet, "wrong", true, &keys, &keys_len));
  CHECK(keys == NULL && keys_len == 0);
  EXPECT_OK(monero_wallet_get_keys_file_buffer(wallet, PASSWORD, true, &keys, &keys_len));
  EXPECT_OK(monero_wallet_open_data(PASSWORD, MAINNET, keys, keys_len, NULL, 0, &opened));
  EXPECT_OK(monero_wallet_is_view_only(opened, &flag));
  CHECK(flag);
  EXPECT_OK(monero_wallet_get_primary_address(opened, &text));
  CHECK(text != NULL && strcmp(text, ADDRESS) == 0);
  monero_utils_free(text);
  monero_utils_free(keys);
  monero_wallet_free(opened);

  // the wallet that was exported is closed: it can't export any more
  keys = NULL;
  EXPECT_OK(monero_wallet_close(wallet, false));
  EXPECT_ERR(monero_wallet_get_keys_file_buffer(wallet, PASSWORD, false, &keys, &keys_len));
  CHECK(keys == NULL && keys_len == 0);
  monero_wallet_free(wallet);
  remove_files(path);
}

int main(void) {
  test_wait_for_next_block_timeout();
  test_address_book();
  test_accounts_and_subaddresses();
  test_change_password();
  test_wallet_files_in_memory();
  test_regtest_network();
  test_regtest_random_restore_height();
  test_create_from_config();
  test_listener_one_wallet();
  test_attributes_and_settings();
  test_keys_and_version();
  test_key_images_and_outputs();
  test_json_depth_limit();
  test_malformed_queries_free_what_they_built();
  test_sync_period();
  test_null_arrays();
  test_tx_notes();
  test_daemon_connection();
  test_close();
  test_daemon_surface();

  printf("%d/%d checks passed\n", g_checks - g_failures, g_checks);
  return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
