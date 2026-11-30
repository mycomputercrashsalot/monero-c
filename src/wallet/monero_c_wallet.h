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

#ifndef MONERO_C_WALLET_H
#define MONERO_C_WALLET_H

#include "utils/monero_c_utils.h"
#include "common/monero_c_rpc_connection.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ------------------------------- WALLET ------------------------------------
// wraps the monero_wallet methods of the same name. A JSON argument can't nest deeper than 64
// levels. On error the call returns MONERO_ERROR, monero_last_error() gives the message, string,
// array and handle outputs are NULL, counts are 0 and scalar outputs are unchanged
// On POSIX systems, local full-wallet files and their .keys files are made with no permission for
// the group and the others: the creation, save, close with save, password change and move run with
// a umask of 077, so the files are never readable for others, even for a moment, and they are set
// to mode 0600 after the call too, for the files that were already there. The umask belongs to the
// process, so it is 077 for every thread while one of those calls runs, and the one that was there
// is put back when the last of them returns. A program that makes a file at that time has to chmod it.
// monero_wallet_open() takes the permission of the group and the others away from the files of a
// wallet that has it, if they belong to the user

/**
 * Opaque handle to a wallet. Full wallets come from monero_wallet_create_random(),
 * monero_wallet_create_from_seed(), monero_wallet_create_from_keys() and monero_wallet_open().
 * Keys-only wallets come from the monero_wallet_keys_create_*() functions. Light wallets come
 * from monero_wallet_light_create() and monero_wallet_light_open(). Release the handle
 * with monero_wallet_free().
 *
 * @par Thread safety
 * Don't use one handle from two threads at once, except to call monero_wallet_request_shutdown().
 * The callbacks of a listener run one at a time, in order, on a thread of monero_c that the listener owns, and with no lock of the wallet held.
 * A callback can call the wallet it came from. A call that needs what a running sync holds, such as monero_wallet_get_balance(),
 * monero_wallet_get_unlocked_balance(), monero_wallet_get_txs(), monero_wallet_get_outputs() or monero_wallet_get_accounts(), waits until the
 * sync is done, and the sync does not wait for the callback. Don't free the handle from a callback.
 */
typedef struct monero_wallet monero_wallet;

/**
 * Opaque listener that receives the wallet's notifications. Create it with
 * monero_wallet_listener_create() and release it with monero_wallet_listener_free().
 *
 * @par Thread safety
 * Don't add, remove or free the same listener from two threads at once. Adding one listener to
 * two wallets from two threads is safe, and one of the adds fails.
 *
 * @par Delivery
 * The wallet puts its notifications in a queue of the listener, and a thread of monero_c calls the callbacks from it, so a notification is
 * called a short time after it happened. A sync progress or a balance that waits is replaced by the newer one, and when more than 100000
 * new blocks wait, the oldest are dropped. An output is never dropped. monero_wallet_sync(), monero_wallet_scan_txs(),
 * monero_wallet_rescan_blockchain() and monero_wallet_close() return after the callbacks they caused have returned, and after
 * monero_wallet_remove_listener() returns, no callback of that listener starts. A callback can remove or free its own listener, which then
 * waits for no one. A callback that does not return holds the calls that wait for it: monero_wallet_sync(), monero_wallet_scan_txs(),
 * monero_wallet_rescan_blockchain(), monero_wallet_close(), monero_wallet_remove_listener() and monero_wallet_listener_free(). An exception
 * that leaves a callback is ignored.
 */
typedef struct monero_wallet_listener monero_wallet_listener;

/**
 * Called with the progress of a sync. The message is valid only during the call.
 *
 * @param user_data is the user_data of the monero_wallet_listener_callbacks
 * @param height is the height of the synced block
 * @param start_height is the starting height of the sync request
 * @param end_height is the ending height of the sync request
 * @param percent_done is the sync progress, from 0 to 1
 * @param message is a human-readable description of the progress
 */
typedef void (*monero_wallet_on_sync_progress_fn)(void* user_data, uint64_t height, uint64_t start_height, uint64_t end_height, double percent_done, const char* message);

/**
 * Called when a new block is processed.
 *
 * @param user_data is the user_data of the monero_wallet_listener_callbacks
 * @param height is the height of the new block
 */
typedef void (*monero_wallet_on_new_block_fn)(void* user_data, uint64_t height);

/**
 * Called when the balances of the wallet change.
 *
 * @param user_data is the user_data of the monero_wallet_listener_callbacks
 * @param new_balance is the new balance in atomic units
 * @param new_unlocked_balance is the new unlocked balance in atomic units
 */
typedef void (*monero_wallet_on_balances_changed_fn)(void* user_data, uint64_t new_balance, uint64_t new_unlocked_balance);

/**
 * Called when the wallet receives an output. The JSON is valid only during the call.
 *
 * @param user_data is the user_data of the monero_wallet_listener_callbacks
 * @param output_json is a JSON object with the output in its transaction and its block, {"blocks":[...]}, as
 *        monero_wallet_get_outputs() returns it. The block has the height of the transaction, and none if the transaction is in the pool.
 *        The transaction has its hash, its unlock time and whether it is locked, and the output is in its "outputs" with its amount
 *        and the indices of its account and subaddress
 */
typedef void (*monero_wallet_on_output_received_fn)(void* user_data, const char* output_json);

/**
 * Called when the wallet spends an output. The JSON is valid only during the call.
 *
 * @param user_data is the user_data of the monero_wallet_listener_callbacks
 * @param output_json is a JSON object with the spent output in its transaction and its block, {"blocks":[...]}, as
 *        monero_wallet_get_outputs() returns it. The block has the height of the transaction, and none if the transaction is in the pool.
 *        The transaction has its hash, its unlock time and whether it is locked, and the output is in its "inputs" with its amount
 *        and the indices of its account and subaddress
 */
typedef void (*monero_wallet_on_output_spent_fn)(void* user_data, const char* output_json);

/**
 * Callbacks of a wallet listener. The struct is copied by monero_wallet_listener_create().
 * A NULL callback is skipped.
 *
 * Set struct_size to sizeof(monero_wallet_listener_callbacks). A later version of monero_c can add callbacks at the end of the struct,
 * and copies only as many bytes as struct_size says, so a program built with this header keeps working, and a callback that the
 * program's struct doesn't have is NULL.
 */
typedef struct monero_wallet_listener_callbacks {
  uint32_t struct_size;  /**< is sizeof(monero_wallet_listener_callbacks) as the program was built with it. monero_wallet_listener_create() fails if it is less than the size up to and including user_data */
  void* user_data;  /**< is passed to every callback, and monero_c doesn't read it */
  monero_wallet_on_sync_progress_fn on_sync_progress;  /**< is called with the progress of a sync, or NULL to skip */
  monero_wallet_on_new_block_fn on_new_block;  /**< is called with each new block, or NULL to skip */
  monero_wallet_on_balances_changed_fn on_balances_changed;  /**< is called when the balances change, or NULL to skip */
  monero_wallet_on_output_received_fn on_output_received;  /**< is called when the wallet receives an output, or NULL to skip */
  monero_wallet_on_output_spent_fn on_output_spent;  /**< is called when the wallet spends an output, or NULL to skip */
} monero_wallet_listener_callbacks;

/**
 * Create a wallet with a new random seed and save it to disk. The keys are written to path + ".keys".
 * The wallet scans from an estimate of the current height, or from 0 on regtest.
 *
 * @param path is the path of the wallet file
 * @param password encrypts the wallet files. NULL or "" for no password
 * @param network_type is the monero_utils_network_type of the wallet
 * @param language is the seed language. NULL for English
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_create_random(const char* path, const char* password, int32_t network_type, const char* language, monero_wallet** out_wallet);

/**
 * Restore a wallet from its mnemonic seed and save it to disk.
 *
 * @param path is the path of the wallet file
 * @param password encrypts the wallet files. NULL or "" for no password
 * @param network_type is the monero_utils_network_type of the wallet
 * @param seed is the mnemonic seed, at most 4096 bytes
 * @param seed_offset is the passphrase that extends the seed. NULL or "" for none
 * @param restore_height is the first block to scan. 0 scans from the genesis block
 * @param language is the seed language. NULL for English
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_create_from_seed(const char* path, const char* password, int32_t network_type, const char* seed, const char* seed_offset, uint64_t restore_height, const char* language, monero_wallet** out_wallet);

/**
 * Restore a wallet from its keys and save it to disk. Without a private spend key the wallet
 * is view-only.
 *
 * @param path is the path of the wallet file
 * @param password encrypts the wallet files. NULL or "" for no password
 * @param network_type is the monero_utils_network_type of the wallet
 * @param address is the primary address
 * @param private_view_key is the private view key, in hex
 * @param private_spend_key is the private spend key, in hex. NULL or "" for a view-only wallet
 * @param restore_height is the first block to scan. 0 scans from the genesis block
 * @param language is the seed language. NULL for English
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_create_from_keys(const char* path, const char* password, int32_t network_type, const char* address, const char* private_view_key, const char* private_spend_key, uint64_t restore_height, const char* language, monero_wallet** out_wallet);

/**
 * Create a full wallet from a monero_wallet_config, which the other creation functions can't do: it can connect the wallet
 * to a daemon when it is created, set the trust in the daemon, scan more accounts and subaddresses than the 50 and 200 of
 * wallet2, and restore a multisig wallet. The wallet is restored from its seed if the config has one, from its keys if it has
 * the address or the private keys, and has a new random seed otherwise.
 *
 * The fields of the JSON, all optional but networkType, and the ones that are null are ignored:
 * - path: the wallet file, written with its .keys file. Without it the wallet stays in memory
 * - password: encrypts the wallet files
 * - networkType: a monero_utils_network_type. 3 is regtest
 * - seed, seedOffset: the mnemonic to restore, and its offset
 * - primaryAddress, privateViewKey, privateSpendKey: the keys to restore. The spend key can be left out for a view-only wallet
 * - restoreHeight: the first block to scan, 0 by default
 * - language: the seed language, English by default
 * - server: the daemon, as the JSON of a monero_rpc_connection (uri, username, password, proxyUri, sslVerify)
 * - isTrustedDaemon: unset trusts a daemon on a local address only
 * - accountLookahead, subaddressLookahead: the accounts and the subaddresses of each that the wallet scans. Both or none
 * - isMultisig: restores a multisig wallet, and the seed is then its multisig data in hex, which monero_wallet_get_seed()
 *   returns for a multisig wallet
 *
 * A seed and keys together fail. So does a restore height with neither of them, since a random wallet starts from the current
 * height, or from 0 on regtest, and it can't start from another.
 *
 * @param config_json is the JSON-serialized monero_wallet_config
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_create(const char* config_json, monero_wallet** out_wallet);

/**
 * Open a wallet from its files on disk. On POSIX systems, if the wallet file or its .keys file is readable or writable for the group or the others and
 * belongs to the user that opens it, the call takes that permission away (a mode 0644 becomes 0600), once the wallet is open. It doesn't fail for
 * that: a file that can't be changed is opened as it is, and a wallet that doesn't open, with a wrong password, is left as it was.
 *
 * @param path is the path of the wallet file
 * @param password decrypts the wallet files. NULL or "" for no password
 * @param network_type is the monero_utils_network_type of the wallet
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_open(const char* path, const char* password, int32_t network_type, monero_wallet** out_wallet);

/**
 * Open a full wallet from the contents of its keys file and of its cache file, which monero_wallet_get_keys_file_buffer() and
 * monero_wallet_get_cache_file_buffer() give. The wallet has no files, so monero_wallet_save() does nothing, and the caller exports
 * it again to keep what it did. It has no daemon connection either, as with monero_wallet_open(): give it one with
 * monero_wallet_set_daemon_connection().
 *
 * @param password decrypts the keys file. NULL or "" for no password
 * @param network_type is the monero_utils_network_type of the wallet
 * @param keys_data is the contents of the keys file
 * @param keys_len is the length of keys_data, which can't be 0
 * @param cache_data is the contents of the cache file, or NULL for none: the wallet then scans from its restore height again
 * @param cache_len is the length of cache_data, 0 when cache_data is NULL
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR, for the wrong password or contents that are not a keys file
 */
MONERO_EXPORT monero_result monero_wallet_open_data(const char* password, int32_t network_type, const uint8_t* keys_data, size_t keys_len, const uint8_t* cache_data, size_t cache_len, monero_wallet** out_wallet);

/**
 * Check if a wallet exists at the given path. It looks for the keys file, path + ".keys".
 *
 * @param path is the path of the wallet file
 * @param out_exists receives true if the wallet exists
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_exists(const char* path, bool* out_exists);

/**
 * Get the languages a mnemonic seed can be written in.
 *
 * @param out_json receives a JSON array of language names. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_seed_languages(char** out_json);

/**
 * Create a keys-only wallet with a new random seed. It has no files, so monero_wallet_save() and
 * monero_wallet_close(wallet, true) fail on it. It also has no height, sync or transactions.
 *
 * @param network_type is the monero_utils_network_type of the wallet
 * @param language is the seed language. NULL for English
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_keys_create_random(int32_t network_type, const char* language, monero_wallet** out_wallet);

/**
 * Restore a keys-only wallet from its mnemonic seed.
 *
 * @param network_type is the monero_utils_network_type of the wallet
 * @param seed is the mnemonic seed, at most 4096 bytes
 * @param seed_offset is the passphrase that extends the seed. NULL or "" for none
 * @param language is the seed language. NULL for English
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_keys_create_from_seed(int32_t network_type, const char* seed, const char* seed_offset, const char* language, monero_wallet** out_wallet);

/**
 * Restore a keys-only wallet from its keys. Without a private spend key the wallet is view-only.
 *
 * @param network_type is the monero_utils_network_type of the wallet
 * @param address is the primary address
 * @param private_view_key is the private view key, in hex
 * @param private_spend_key is the private spend key, in hex. NULL or "" for a view-only wallet
 * @param language is the seed language. NULL for English
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_keys_create_from_keys(int32_t network_type, const char* address, const char* private_view_key, const char* private_spend_key, const char* language, monero_wallet** out_wallet);

/**
 * Save the wallet to disk.
 *
 * @param wallet is the wallet handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_save(monero_wallet* wallet);

/**
 * Get the contents of the keys file of a full wallet, which monero_wallet_open_data() opens, without writing a file. The keys are
 * encrypted with the password, so the buffer is as safe as the keys file, and it is freed with monero_utils_free() like any other
 * buffer. A keys wallet and a wallet of a server fail with "not supported".
 *
 * @param wallet is the wallet handle
 * @param password is the password of the wallet, which also encrypts the keys of the buffer. A different one fails. NULL or "" for
 *   a wallet that has none
 * @param view_only leaves the private spend key out, so the buffer opens a view-only wallet
 * @param out_data receives the buffer, freed with monero_utils_free()
 * @param out_len receives the length of the buffer
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_keys_file_buffer(monero_wallet* wallet, const char* password, bool view_only, uint8_t** out_data, size_t* out_len);

/**
 * Get the contents of the cache file of a full wallet, which monero_wallet_open_data() opens: the transactions, the outputs and
 * the notes that the wallet has, and the blocks that it has scanned, without writing a file. A keys wallet and a wallet of a server
 * fail with "not supported".
 *
 * @param wallet is the wallet handle
 * @param out_data receives the buffer, freed with monero_utils_free()
 * @param out_len receives the length of the buffer
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_cache_file_buffer(monero_wallet* wallet, uint8_t** out_data, size_t* out_len);

/**
 * Close the wallet. Its methods fail afterwards, but the handle must still be freed. A keys wallet has no files, so
 * closing it with save set fails and leaves it open.
 *
 * @param wallet is the wallet handle
 * @param save saves the wallet to disk before closing it
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_close(monero_wallet* wallet, bool save);

/**
 * Ask a full wallet to stop what it is doing, so that the calls that other threads have in flight on it return soon. A
 * request to the daemon is aborted and its call fails, and a sync stops after the batch of blocks that it is on. The calls that
 * need the daemon fail from then on. It is the only function that may run while another thread is inside a call of the same
 * wallet. Call monero_wallet_close() and monero_wallet_free() once those calls have returned, since they can't use a closed or
 * freed wallet. A wallet that is already closed ignores it. Keys-only and RPC wallets have nothing to abort, so it fails for them.
 *
 * @param wallet is the wallet handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_request_shutdown(monero_wallet* wallet);

/**
 * Release a wallet handle. A wallet that is still open is closed without saving, so call
 * monero_wallet_save() first to keep the changes. Passing NULL does nothing.
 *
 * @param wallet is the handle to release
 */
MONERO_EXPORT void monero_wallet_free(monero_wallet* wallet);

/**
 * Get the network of the wallet.
 *
 * @param wallet is the wallet handle
 * @param out_network_type receives the network
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_network_type(monero_wallet* wallet, monero_utils_network_type* out_network_type);

/**
 * Check if the wallet is view-only, which means it has no private spend key.
 *
 * @param wallet is the wallet handle
 * @param out_view_only receives true for a view-only wallet
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_is_view_only(monero_wallet* wallet, bool* out_view_only);

/**
 * Check if the wallet is a multisig wallet. Keys-only wallets don't support multisig, so this fails
 * for them.
 *
 * @param wallet is the wallet handle
 * @param out_multisig receives true for a multisig wallet
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_is_multisig(monero_wallet* wallet, bool* out_multisig);

/**
 * Get the mnemonic seed of the wallet. Fails for a view-only wallet.
 *
 * @param wallet is the wallet handle
 * @param out_seed receives the seed. Free with monero_utils_free_secret()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_seed(monero_wallet* wallet, char** out_seed);

/**
 * Get the language of the mnemonic seed.
 *
 * @param wallet is the wallet handle
 * @param out_language receives the language name. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_seed_language(monero_wallet* wallet, char** out_language);

/**
 * Get the primary address of the wallet.
 *
 * @param wallet is the wallet handle
 * @param out_address receives the address. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_primary_address(monero_wallet* wallet, char** out_address);

/**
 * Get the private view key of the wallet, in hex.
 *
 * @param wallet is the wallet handle
 * @param out_key receives the key. Free with monero_utils_free_secret()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_private_view_key(monero_wallet* wallet, char** out_key);

/**
 * Get the private spend key of the wallet, in hex. Fails for a view-only wallet.
 *
 * @param wallet is the wallet handle
 * @param out_key receives the key. Free with monero_utils_free_secret()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_private_spend_key(monero_wallet* wallet, char** out_key);

/**
 * Get the height of the blocks the wallet has synced to.
 *
 * @param wallet is the wallet handle
 * @param out_height receives the height
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_height(monero_wallet* wallet, uint64_t* out_height);

/**
 * Get the balance of the wallet, including funds that are still locked.
 *
 * @param wallet is the wallet handle
 * @param out_balance receives the balance in atomic units
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_balance(monero_wallet* wallet, uint64_t* out_balance);

/**
 * Get the unlocked balance of the wallet, the part that can be spent now.
 *
 * @param wallet is the wallet handle
 * @param out_balance receives the unlocked balance in atomic units
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_unlocked_balance(monero_wallet* wallet, uint64_t* out_balance);

/**
 * Get the balance of an account, including funds that are still locked.
 * Keys-only wallets don't support it.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the account index
 * @param out_balance receives the balance in atomic units
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_account_balance(monero_wallet* wallet, uint32_t account_idx, uint64_t* out_balance);

/**
 * Get the balance of a subaddress, including funds that are still locked.
 * Keys-only wallets don't support it.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the account index
 * @param subaddress_idx is the subaddress index within the account
 * @param out_balance receives the balance in atomic units
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_subaddress_balance(monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, uint64_t* out_balance);

/**
 * Get the unlocked balance of an account, the part that can be spent now.
 * Keys-only wallets don't support it.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the account index
 * @param out_balance receives the unlocked balance in atomic units
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_account_unlocked_balance(monero_wallet* wallet, uint32_t account_idx, uint64_t* out_balance);

/**
 * Get the unlocked balance of a subaddress, the part that can be spent now.
 * Keys-only wallets don't support it.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the account index
 * @param subaddress_idx is the subaddress index within the account
 * @param out_balance receives the unlocked balance in atomic units
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_subaddress_unlocked_balance(monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, uint64_t* out_balance);

/**
 * Key that signs a message. Values match monero-cpp's monero_message_signature_type.
 */
typedef enum monero_message_signature_type {
  MONERO_MESSAGE_SIGN_WITH_SPEND_KEY = 0,  /**< the spend key signs the message */
  MONERO_MESSAGE_SIGN_WITH_VIEW_KEY = 1  /**< the view key signs the message */
} monero_message_signature_type;

/**
 * Get the address of an account and subaddress. Account 0, subaddress 0 is the primary address.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the account index
 * @param subaddress_idx is the subaddress index within the account
 * @param out_address receives the address. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_address(monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, char** out_address);

/**
 * Get the integrated address of a standard address and a payment ID.
 *
 * @param wallet is the wallet handle
 * @param standard_address is the standard address. NULL or "" for the primary address
 * @param payment_id is the payment ID, in hex. NULL or "" for a random one
 * @param out_json receives the JSON-serialized monero_integrated_address. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_integrated_address(monero_wallet* wallet, const char* standard_address, const char* payment_id, char** out_json);

/**
 * Decode an integrated address into its standard address and payment ID.
 *
 * @param wallet is the wallet handle
 * @param integrated_address is the integrated address
 * @param out_json receives the JSON-serialized monero_integrated_address. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_decode_integrated_address(monero_wallet* wallet, const char* integrated_address, char** out_json);

/**
 * Get an account, with or without its subaddresses. See skip_balances for the wallet of a server.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the account index
 * @param include_subaddresses is true to include the subaddresses of the account
 * @param skip_balances is true to leave "balance", "unlockedBalance", "numUnspentOutputs" and "numBlocksToUnlock" out of the
 *   subaddresses, which saves a request to the server of a wallet of a server. The balances of the account are always there. A full
 *   wallet has them in memory and ignores it
 * @param out_json receives the JSON-serialized monero_account. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_account(monero_wallet* wallet, uint32_t account_idx, bool include_subaddresses, bool skip_balances, char** out_json);

/**
 * Get the subaddresses of an account. With no indices, a full wallet and a wallet of a server return all of them. Keys-only
 * wallets can't enumerate their subaddresses, so they need the indices.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the account index
 * @param subaddress_indices are the subaddress indices, or NULL for all of them
 * @param num_subaddress_indices is the number of elements in subaddress_indices, 0 for all of them
 * @param skip_balances is true to leave "balance", "unlockedBalance", "numUnspentOutputs" and "numBlocksToUnlock" out, which saves a
 *   request to the server of a wallet of a server. A full wallet has them in memory and ignores it
 * @param out_json receives {"subaddresses":[...]}, the monero_subaddress of the account. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_subaddresses(monero_wallet* wallet, uint32_t account_idx, const uint32_t* subaddress_indices, size_t num_subaddress_indices, bool skip_balances, char** out_json);

/**
 * Sign a message with the spend key or the view key of an account and subaddress.
 *
 * @param wallet is the wallet handle
 * @param message is the message to sign
 * @param signature_type is the monero_message_signature_type, the key that signs the message
 * @param account_idx is the account index
 * @param subaddress_idx is the subaddress index within the account
 * @param out_signature receives the signature. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_sign_message(monero_wallet* wallet, const char* message, int32_t signature_type, uint32_t account_idx, uint32_t subaddress_idx, char** out_signature);

/**
 * Verify a signature made by monero_wallet_sign_message() for an address. A signature that doesn't
 * match is not an error. The result has isGood set to false.
 *
 * @param wallet is the wallet handle
 * @param message is the signed message
 * @param address is the address that signed the message
 * @param signature is the signature
 * @param out_json receives the JSON-serialized monero_message_signature_result. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_verify_message(monero_wallet* wallet, const char* message, const char* address, const char* signature, char** out_json);

/**
 * Fee priority of a transaction. Values match monero-cpp's monero_tx_priority.
 */
typedef enum monero_tx_priority {
  MONERO_TX_PRIORITY_DEFAULT = 0,  /**< the priority that the wallet uses by default */
  MONERO_TX_PRIORITY_UNIMPORTANT = 1,  /**< the lowest fee */
  MONERO_TX_PRIORITY_NORMAL = 2,  /**< a normal fee */
  MONERO_TX_PRIORITY_ELEVATED = 3  /**< a higher fee */
} monero_tx_priority;

/**
 * Add an address to the address book.
 *
 * @param wallet is the wallet handle
 * @param address is the address to add
 * @param description is the description of the address. NULL or "" for none
 * @param out_index receives the index of the new entry
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_add_address_book_entry(monero_wallet* wallet, const char* address, const char* description, uint64_t* out_index);

/**
 * Edit an address book entry. A NULL address or description is left unchanged.
 *
 * @param wallet is the wallet handle
 * @param index is the index of the entry
 * @param address is the new address, or NULL
 * @param description is the new description, or NULL
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_edit_address_book_entry(monero_wallet* wallet, uint64_t index, const char* address, const char* description);

/**
 * Delete an address book entry.
 *
 * @param wallet is the wallet handle
 * @param index is the index of the entry
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_delete_address_book_entry(monero_wallet* wallet, uint64_t index);

/**
 * Get the address book entries with the given indices. With no indices, all of them are returned.
 *
 * @param wallet is the wallet handle
 * @param indices are the indices of the entries
 * @param num_indices is the number of elements in indices
 * @param out_json receives {"entries":[...]}, the monero_address_book_entry of the address book. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_address_book_entries(monero_wallet* wallet, const uint64_t* indices, size_t num_indices, char** out_json);

/**
 * Change the password of the wallet files.
 *
 * @param wallet is the wallet handle
 * @param old_password is the current password
 * @param new_password is the new password
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_change_password(monero_wallet* wallet, const char* old_password, const char* new_password);

/**
 * Create an account, with the next account index.
 *
 * @param wallet is the wallet handle
 * @param label is the label of the account. NULL or "" for none
 * @param out_json receives the JSON-serialized monero_account. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_create_account(monero_wallet* wallet, const char* label, char** out_json);

/**
 * Create a subaddress in an account.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the index of the account
 * @param label is the label of the subaddress. NULL or "" for none
 * @param out_json receives the JSON-serialized monero_subaddress. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_create_subaddress(monero_wallet* wallet, uint32_t account_idx, const char* label, char** out_json);

/**
 * Get the accounts of the wallet, optionally only those with a tag. The wallet of a server filters by the tag, and the full wallet has
 * no account tags, so it ignores it, as monero-cpp does and monero-java too.
 *
 * @param wallet is the wallet handle
 * @param include_subaddresses is true to include the subaddresses of each account
 * @param tag is the tag of the accounts. NULL or "" for all of them
 * @param skip_balances is true to leave "balance", "unlockedBalance", "numUnspentOutputs" and "numBlocksToUnlock" out of the
 *   subaddresses, which saves a request to the server of a wallet of a server. The balances of the accounts are always there. A full
 *   wallet has them in memory and ignores it
 * @param out_json receives {"accounts":[...]}, the monero_account of the wallet. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_accounts(monero_wallet* wallet, bool include_subaddresses, const char* tag, bool skip_balances, char** out_json);

/**
 * Get the subaddress that an address belongs to, with its account and subaddress indices.
 *
 * @param wallet is the wallet handle
 * @param address is the address
 * @param out_json receives the JSON-serialized monero_subaddress. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_address_index(monero_wallet* wallet, const char* address, char** out_json);

/**
 * Get a subaddress by its indices. Full wallets don't support it.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the index of the account
 * @param subaddress_idx is the index of the subaddress within the account
 * @param out_json receives the JSON-serialized monero_subaddress. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_subaddress(monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, char** out_json);

/**
 * Set the label of an account, which is the label of its primary address: it is the same as monero_wallet_set_subaddress_label() with
 * the subaddress index 0.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the index of the account
 * @param label is the new label. NULL or "" to clear it
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_set_account_label(monero_wallet* wallet, uint32_t account_idx, const char* label);

/**
 * Set the label of a subaddress.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the index of the account
 * @param subaddress_idx is the index of the subaddress within the account
 * @param label is the new label. NULL or "" to clear it
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_set_subaddress_label(monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, const char* label);

/**
 * Set the label of an account tag. Full wallets don't support it.
 *
 * @param wallet is the wallet handle
 * @param tag is the tag
 * @param label is the new label
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_set_account_tag_label(monero_wallet* wallet, const char* tag, const char* label);

/**
 * Get the account tags of the wallet. Full wallets don't support it.
 *
 * @param wallet is the wallet handle
 * @param out_json receives a JSON array of monero_account_tag. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_account_tags(monero_wallet* wallet, char** out_json);

/**
 * Tag accounts with a tag. Full wallets don't support it.
 *
 * @param wallet is the wallet handle
 * @param tag is the tag
 * @param account_indices are the indices of the accounts
 * @param num_account_indices is the number of elements in account_indices
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_tag_accounts(monero_wallet* wallet, const char* tag, const uint32_t* account_indices, size_t num_account_indices);

/**
 * Remove the tags of accounts. Full wallets don't support it.
 *
 * @param wallet is the wallet handle
 * @param account_indices are the indices of the accounts
 * @param num_account_indices is the number of elements in account_indices
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_untag_accounts(monero_wallet* wallet, const uint32_t* account_indices, size_t num_account_indices);

/**
 * Get an attribute, a key and value that the wallet stores with its files.
 *
 * @param wallet is the wallet handle
 * @param key is the key of the attribute
 * @param out_found receives true if the attribute exists
 * @param out_value receives the value, or NULL if it doesn't exist. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_attribute(monero_wallet* wallet, const char* key, bool* out_found, char** out_value);

/**
 * Set an attribute.
 *
 * @param wallet is the wallet handle
 * @param key is the key of the attribute
 * @param value is the value of the attribute
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_set_attribute(monero_wallet* wallet, const char* key, const char* value);

/**
 * Get the default priority of the fee of the transactions.
 *
 * @param wallet is the wallet handle
 * @param out_priority receives the priority
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_default_fee_priority(monero_wallet* wallet, monero_tx_priority* out_priority);

/**
 * Get the path of the wallet file.
 *
 * @param wallet is the wallet handle
 * @param out_path receives the path. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_path(monero_wallet* wallet, char** out_path);

/**
 * Get the public view key of the wallet, in hex.
 *
 * @param wallet is the wallet handle
 * @param out_key receives the key. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_public_view_key(monero_wallet* wallet, char** out_key);

/**
 * Get the public spend key of the wallet, in hex.
 *
 * @param wallet is the wallet handle
 * @param out_key receives the key. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_public_spend_key(monero_wallet* wallet, char** out_key);

/**
 * Get the version of the wallet library.
 *
 * @param wallet is the wallet handle
 * @param out_json receives the JSON-serialized monero_version. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_version(monero_wallet* wallet, char** out_json);

/**
 * Get the height from which the wallet scans the blocks.
 *
 * @param wallet is the wallet handle
 * @param out_height receives the height
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_restore_height(monero_wallet* wallet, uint64_t* out_height);

/**
 * Set the height from which the wallet scans the blocks.
 *
 * @param wallet is the wallet handle
 * @param restore_height is the height
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_set_restore_height(monero_wallet* wallet, uint64_t restore_height);

/**
 * Check if the wallet is closed.
 *
 * @param wallet is the wallet handle
 * @param out_closed receives true if the wallet is closed
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_is_closed(monero_wallet* wallet, bool* out_closed);

/**
 * Export the signed key images of the wallet.
 *
 * @param wallet is the wallet handle
 * @param all is true to export all the key images, and false to export the ones since the last export
 * @param out_json receives the JSON-serialized monero_key_image_export_result. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_export_key_images(monero_wallet* wallet, bool all, char** out_json);

/**
 * Get the key images of the outputs that the wallet imported last. They are the ones that monero_wallet_export_key_images() exports with
 * all false, so a program that imports outputs into a wallet gets back the key images that the wallet is waiting for.
 *
 * @param wallet is the wallet handle
 * @param out_json receives a JSON array of monero_key_image, with the hex and the signature of each. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_new_key_images_from_last_import(monero_wallet* wallet, char** out_json);

/**
 * Import key images into the wallet.
 *
 * @param wallet is the wallet handle
 * @param key_images_json is a JSON array of monero_key_image
 * @param offset is the index of the first key image among the wallet's outputs
 * @param out_json receives the JSON-serialized monero_key_image_import_result. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_import_key_images(monero_wallet* wallet, const char* key_images_json, uint64_t offset, char** out_json);

/**
 * Export the outputs of the wallet.
 *
 * @param wallet is the wallet handle
 * @param all is true to export all the outputs, and false to export the ones since the last export
 * @param out_hex receives the outputs in hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_export_outputs(monero_wallet* wallet, bool all, char** out_hex);

/**
 * Import outputs into the wallet.
 *
 * @param wallet is the wallet handle
 * @param outputs_hex are the outputs, in hex
 * @param out_num_imported receives the number of imported outputs
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_import_outputs(monero_wallet* wallet, const char* outputs_hex, int32_t* out_num_imported);

/**
 * Freeze an output, so the wallet doesn't spend it. Fails for an unknown key image.
 *
 * @param wallet is the wallet handle
 * @param key_image is the key image of the output, in hex
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_freeze_output(monero_wallet* wallet, const char* key_image);

/**
 * Thaw a frozen output. Fails for an unknown key image.
 *
 * @param wallet is the wallet handle
 * @param key_image is the key image of the output, in hex
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_thaw_output(monero_wallet* wallet, const char* key_image);

/**
 * Check if an output is frozen. Fails for an unknown key image.
 *
 * @param wallet is the wallet handle
 * @param key_image is the key image of the output, in hex
 * @param out_frozen receives true if the output is frozen
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_is_output_frozen(monero_wallet* wallet, const char* key_image, bool* out_frozen);

/**
 * Get the note of a transaction.
 *
 * @param wallet is the wallet handle
 * @param tx_hash is the hash of the transaction
 * @param out_note receives the note. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_tx_note(monero_wallet* wallet, const char* tx_hash, char** out_note);

/**
 * Set the note of a transaction.
 *
 * @param wallet is the wallet handle
 * @param tx_hash is the hash of the transaction
 * @param note is the note
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_set_tx_note(monero_wallet* wallet, const char* tx_hash, const char* note);

/**
 * Get the notes of transactions.
 *
 * @param wallet is the wallet handle
 * @param tx_hashes are the hashes of the transactions
 * @param num_tx_hashes is the number of elements in tx_hashes
 * @param out_json receives a JSON array of notes. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_tx_notes(monero_wallet* wallet, const char* const* tx_hashes, size_t num_tx_hashes, char** out_json);

/**
 * Set the notes of transactions. Each note goes with the hash at the same position.
 *
 * @param wallet is the wallet handle
 * @param tx_hashes are the hashes of the transactions
 * @param notes are the notes
 * @param num_tx_hashes is the number of elements in tx_hashes and notes
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_set_tx_notes(monero_wallet* wallet, const char* const* tx_hashes, const char* const* notes, size_t num_tx_hashes);

/**
 * Set the daemon connection of the wallet.
 *
 * @param wallet is the wallet handle
 * @param uri is the URI of the daemon
 * @param username is the username of the daemon. NULL or "" for none
 * @param password is the password of the daemon. NULL or "" for none
 * @param proxy_uri is the URI of a proxy. NULL or "" for none
 * @param is_trusted is true if the daemon is trusted and false if it is not. NULL trusts it only if its address is local
 * @param ssl_verify is true to verify the daemon's TLS certificate and hostname
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_set_daemon_connection(monero_wallet* wallet, const char* uri, const char* username, const char* password, const char* proxy_uri, const bool* is_trusted, bool ssl_verify);

/**
 * Get the daemon connection of the wallet.
 *
 * @param wallet is the wallet handle
 * @param out_json receives the JSON-serialized monero_rpc_connection, or NULL if there is none. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_daemon_connection(monero_wallet* wallet, char** out_json);

/**
 * Check if the daemon is trusted.
 *
 * @param wallet is the wallet handle
 * @param out_trusted receives true if the daemon is trusted
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_is_daemon_trusted(monero_wallet* wallet, bool* out_trusted);

/**
 * Create a listener from its callbacks. The callbacks are copied, and the listener is released
 * with monero_wallet_listener_free().
 *
 * @param callbacks are the callbacks to call
 * @param out_listener receives the listener
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_listener_create(const monero_wallet_listener_callbacks* callbacks, monero_wallet_listener** out_listener);

/**
 * Release a listener. If the listener is registered with a wallet, it is removed first.
 * Passing NULL does nothing.
 *
 * @param listener is the listener to release
 */
MONERO_EXPORT void monero_wallet_listener_free(monero_wallet_listener* listener);

/**
 * Register a listener with a wallet. Adding it again to the same wallet does nothing. A listener
 * belongs to one wallet at a time, so adding it to another wallet fails until it is removed from
 * the first one.
 *
 * @param wallet is the wallet handle
 * @param listener is the listener to register
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_add_listener(monero_wallet* wallet, monero_wallet_listener* listener);

/**
 * Unregister a listener from a wallet.
 *
 * @param wallet is the wallet handle
 * @param listener is the listener to unregister
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_remove_listener(monero_wallet* wallet, monero_wallet_listener* listener);

/**
 * Unregister all the listeners of a wallet.
 *
 * @param wallet is the wallet handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_remove_listeners(monero_wallet* wallet);

/**
 * Get the listeners that are registered with a wallet. The wallet of a server lists them too, and a keys wallet fails with "not
 * supported". Call it when no other thread uses the wallet, as with the other methods that change or read the listeners.
 *
 * @param wallet is the wallet handle
 * @param out_listeners receives an array of listener handles that the caller still owns. Free the array with monero_utils_free(),
 *   and the listeners with monero_wallet_listener_free()
 * @param out_count receives the number of handles in out_listeners
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_listeners(monero_wallet* wallet, monero_wallet_listener*** out_listeners, size_t* out_count);

// ------------------------------- DAEMON ------------------------------------
// these methods need a daemon connection, see monero_wallet_set_daemon_connection()

/**
 * Synchronize the wallet with the daemon in the calling thread. A daemon that is not synced is skipped, with no block fetched and no
 * error: see monero_wallet_is_daemon_synced(), which is false for a regtest chain that has only the genesis block.
 *
 * @param wallet is the wallet handle
 * @param start_height is the height to sync from, ignored if it is less than the last processed block. NULL for none
 * @param listener receives the notifications of this sync. NULL for none. Free it after the call returns
 * @param out_json receives the JSON-serialized monero_sync_result. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_sync(monero_wallet* wallet, const uint64_t* start_height, monero_wallet_listener* listener, char** out_json);

/**
 * Start a background thread that syncs the wallet with the daemon. Stop it with monero_wallet_stop_syncing().
 *
 * @param wallet is the wallet handle
 * @param sync_period_ms is the maximum time between two syncs in milliseconds, from 1 to 2147483647. A period of 0 would sync again at once, over and over
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_start_syncing(monero_wallet* wallet, uint64_t sync_period_ms);

/**
 * Stop the background thread that syncs the wallet.
 *
 * @param wallet is the wallet handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_stop_syncing(monero_wallet* wallet);

/**
 * Check if the wallet is connected to a daemon.
 *
 * @param wallet is the wallet handle
 * @param out_connected receives true if the wallet is connected
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_is_connected_to_daemon(monero_wallet* wallet, bool* out_connected);

/**
 * Check if the daemon of the wallet is synced with the network, which is when its height is at least the greatest
 * height of its peers and more than 1. It fails if the daemon can not be reached. It reads the two heights that wallet2 keeps for 30
 * seconds, so it can be 30 seconds late. monero_wallet_sync() fetches nothing while it is false, so a wallet that was created on a
 * chain of one block, and got blocks after, syncs none of them for up to 30 seconds.
 *
 * @param wallet is the wallet handle
 * @param out_synced receives true if the daemon is synced
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_is_daemon_synced(monero_wallet* wallet, bool* out_synced);

/**
 * Check if the wallet is synced with the daemon.
 *
 * @param wallet is the wallet handle
 * @param out_synced receives true if the wallet is synced
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_is_synced(monero_wallet* wallet, bool* out_synced);

/**
 * Get the height the daemon of the wallet is synced to. It fails if the daemon can not be reached. wallet2 keeps the answer for 30
 * seconds, so a block that was mined in that time may not be in it.
 *
 * @param wallet is the wallet handle
 * @param out_height receives the height
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_daemon_height(monero_wallet* wallet, uint64_t* out_height);

/**
 * Get the maximum height of the peers the daemon of the wallet is connected to. wallet2 keeps the answer for 30 seconds, as it does
 * for monero_wallet_get_daemon_height().
 *
 * @param wallet is the wallet handle
 * @param out_height receives the height
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_daemon_max_peer_height(monero_wallet* wallet, uint64_t* out_height);

/**
 * Wait until the next block is added to the chain. It blocks until a block arrives, and the wallet
 * must be syncing in the background with monero_wallet_start_syncing(), or it never returns. A light
 * wallet gives up after a minute and answers the height 0, which no block of a chain carries.
 * Neither monero_wallet_stop_syncing() nor monero_wallet_close() wakes it, so call it from a thread
 * that the application can leave behind, use a listener instead, or use
 * monero_wallet_wait_for_next_block_timeout(), which gives up after a time.
 *
 * @param wallet is the wallet handle
 * @param out_height receives the height of the new block, which a light wallet that gave up answers 0
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_wait_for_next_block(monero_wallet* wallet, uint64_t* out_height);

/**
 * Wait until the next block is added to the chain, or until the timeout. The wallet must be syncing in the
 * background with monero_wallet_start_syncing(), or no block comes. A call that times out succeeds, and
 * out_timed_out says so, so the caller can check its own cancellation and wait again. Only the calling thread blocks.
 * A wallet that can't be listened to, such as a wallet that only has the keys, fails.
 *
 * @param wallet is the wallet handle
 * @param timeout_ms is how long to wait, from 1 to 2147483647 milliseconds
 * @param out_height receives the height of the new block, or 0 if the wait timed out
 * @param out_timed_out receives true if no block came within the timeout
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_wait_for_next_block_timeout(monero_wallet* wallet, uint32_t timeout_ms, uint64_t* out_height, bool* out_timed_out);

/**
 * Scan transactions by their hashes. A light wallet server does not carry the transactions of the
 * chain, so a light wallet syncs when the list is empty and refuses a list that names transactions.
 *
 * @param wallet is the wallet handle
 * @param tx_hashes are the hashes of the transactions
 * @param num_tx_hashes is the number of elements in tx_hashes
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_scan_txs(monero_wallet* wallet, const char* const* tx_hashes, size_t num_tx_hashes);

/**
 * Rescan the blockchain from scratch. This discards the destinations of the transactions that the wallet sent,
 * which the blockchain can't restore. The tx keys and the tx notes are kept.
 *
 * @param wallet is the wallet handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rescan_blockchain(monero_wallet* wallet);

/**
 * Rescan the blockchain for spent outputs. It needs a trusted daemon.
 *
 * @param wallet is the wallet handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rescan_spent(monero_wallet* wallet);

/**
 * Get the approximate height of the blockchain at a date. It is a conservative estimate for scanning.
 *
 * @param wallet is the wallet handle
 * @param year is the year
 * @param month is the month, from 1 to 12
 * @param day is the day, from 1 to 31
 * @param out_height receives the height
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_height_by_date(monero_wallet* wallet, uint16_t year, uint8_t month, uint8_t day, uint64_t* out_height);

/**
 * Start mining on the daemon. It needs a trusted daemon. A full wallet and the wallet of a server start with the same defaults.
 *
 * @param wallet is the wallet handle
 * @param num_threads is the number of mining threads. NULL or 0 for one thread
 * @param background_mining is true to mine in the background. NULL for false
 * @param ignore_battery is true to mine on battery power. NULL for false
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_start_mining(monero_wallet* wallet, const uint64_t* num_threads, const bool* background_mining, const bool* ignore_battery);

/**
 * Stop mining on the daemon.
 *
 * @param wallet is the wallet handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_stop_mining(monero_wallet* wallet);

// ---------------------------- TRANSACTIONS ---------------------------------
// the JSON of a query or a config has the same fields as the monero-cpp model it describes
// NULL as a query means every item
//
// monero_wallet_get_txs(), monero_wallet_get_transfers() and monero_wallet_get_outputs() return their results in blocks, as
// {"blocks":[...]}, so that each result has its context. A block has its height and its timestamp, or neither if it holds the
// transactions that aren't in a block yet, in the pool or not relayed, which are all in one block. A block has the transactions
// of the result in its "txs", and a transaction has the transfers or the outputs of the result in "incomingTransfers",
// "outgoingTransfer" and "outputs". A query with no match gives {"blocks":[]}. The transactions come in the order of the blocks, so
// a query by hashes doesn't get them back in the order of its hashes, and the caller sorts them
//
// the calls that make transactions (monero_wallet_create_tx(), monero_wallet_create_txs(), monero_wallet_sweep_output(),
// monero_wallet_sweep_dust()) and the ones that sign or describe them (monero_wallet_sign_txs(), monero_wallet_describe_tx_set())
// return their tx set, as monero-java does: the set itself, with its "txs" and the hex that signs or relays them, "unsignedTxHex"
// for a view-only wallet, "signedTxHex" and "multisigTxHex" where they apply. monero_wallet_sweep_unlocked() can make more than one
// set, so it returns {"txSets":[...]}. A call that makes no txs returns {}. What they return can be passed as it is to
// monero_wallet_relay_tx_json(), monero_wallet_relay_txs_json() and
// monero_wallet_describe_tx_set(), which find the transactions and the set in it

/**
 * Get the transactions of the wallet.
 *
 * @param wallet is the wallet handle
 * @param query_json is the JSON-serialized monero_tx_query, or a query rooted at a block as monero-java sends it, {"txs":[the monero_tx_query]}. NULL for all transactions
 * @param out_json receives a JSON object with the blocks of the monero_tx_wallet that match, with their transfers. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_txs(monero_wallet* wallet, const char* query_json, char** out_json);

/**
 * Get one transaction of the wallet by its hash. It is monero_wallet_get_txs() for one hash.
 *
 * @param wallet is the wallet handle
 * @param tx_hash is the hash of the transaction
 * @param out_json receives a JSON object with the block of the monero_tx_wallet, as monero_wallet_get_txs() returns it, with its transfers.
 *        It is NULL if the wallet has no transaction with that hash, which is not an error. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_tx(monero_wallet* wallet, const char* tx_hash, char** out_json);

/**
 * Get the incoming and outgoing transfers of the wallet.
 *
 * @param wallet is the wallet handle
 * @param query_json is the JSON-serialized monero_transfer_query, which can hold the monero_tx_query of the transactions of the transfers in "txQuery", or a query rooted at a block as monero-java sends it, {"txs":[the monero_tx_query, with the transfer query as its "transferQuery"]}. NULL for all transfers
 * @param out_json receives a JSON object with the blocks of the monero_tx_wallet that have the transfers, and each transfer is in its transaction as a monero_incoming_transfer or a monero_outgoing_transfer. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_transfers(monero_wallet* wallet, const char* query_json, char** out_json);

/**
 * Get the outputs of the wallet that it can spend.
 *
 * @param wallet is the wallet handle
 * @param query_json is the JSON-serialized monero_output_query, which can hold the monero_tx_query of the transactions of the outputs in "txQuery", or a query rooted at a block as monero-java sends it, {"txs":[the monero_tx_query, with the output query as its "outputQuery"]}. NULL for all outputs
 * @param out_json receives a JSON object with the blocks of the monero_tx_wallet that have the outputs, and each monero_output_wallet is in its transaction. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_outputs(monero_wallet* wallet, const char* query_json, char** out_json);

/**
 * Create a transaction that transfers funds from the wallet. It is relayed only if the config says so.
 *
 * @param wallet is the wallet handle
 * @param config_json is the JSON-serialized monero_tx_config
 * @param out_json receives the tx set of the transaction, a JSON object with its "txs" and its hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_create_tx(monero_wallet* wallet, const char* config_json, char** out_json);

/**
 * Create one or more transactions that transfer funds from the wallet. A view-only wallet
 * creates the unsigned hex that monero_wallet_sign_txs() takes, in the tx set. The config has to name the
 * account to send from ("accountIndex"), or the call fails.
 *
 * @param wallet is the wallet handle
 * @param config_json is the JSON-serialized monero_tx_config
 * @param out_json receives the tx set of the transactions, a JSON object with its "txs" and its hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_create_txs(monero_wallet* wallet, const char* config_json, char** out_json);

/**
 * Relay a transaction that was created without relaying.
 *
 * @param wallet is the wallet handle
 * @param tx_metadata is the metadata of the transaction
 * @param out_hash receives the hash of the relayed transaction. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_relay_tx(monero_wallet* wallet, const char* tx_metadata, char** out_hash);

/**
 * Relay a transaction created without relaying, from its JSON. Only the metadata is used, so the output of
 * monero_wallet_create_tx() can be passed as it is. A tx set, or the JSON of tx sets, works too if it holds one transaction.
 *
 * @param wallet is the wallet handle
 * @param tx_json is the JSON-serialized monero_tx_wallet with its metadata, or the tx sets that hold it
 * @param out_hash receives the hash of the relayed transaction. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_relay_tx_json(monero_wallet* wallet, const char* tx_json, char** out_hash);

/**
 * Relay transactions that were created without relaying.
 *
 * @param wallet is the wallet handle
 * @param tx_metadatas are the metadata of the transactions
 * @param num_tx_metadatas is the number of elements in tx_metadatas
 * @param out_json receives a JSON array of the hashes of the relayed transactions. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_relay_txs(monero_wallet* wallet, const char* const* tx_metadatas, size_t num_tx_metadatas, char** out_json);

/**
 * Relay transactions created without relaying, from a JSON array. Only their metadata is used. The JSON of tx sets, or
 * one tx set, works too, and relays all the transactions in it.
 *
 * @param wallet is the wallet handle
 * @param txs_json is a JSON array of monero_tx_wallet with their metadata, or the tx sets that hold them
 * @param out_json receives a JSON array of the hashes of the relayed transactions. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_relay_txs_json(monero_wallet* wallet, const char* txs_json, char** out_json);

/**
 * Submit signed transactions of a view-only wallet.
 *
 * @param wallet is the wallet handle
 * @param signed_tx_hex is the signed transaction hex, from monero_wallet_sign_txs()
 * @param out_json receives a JSON array of the hashes of the submitted transactions. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_submit_txs(monero_wallet* wallet, const char* signed_tx_hex, char** out_json);

/**
 * Sign unsigned transactions of a view-only wallet with the full wallet that created them.
 *
 * @param wallet is the wallet handle
 * @param unsigned_tx_hex is the unsigned transaction hex, from when the transactions were created
 * @param expected_commitment is the "unsignedCommitment" that monero_wallet_describe_tx_set() answered
 *   for the same set, and the sign refuses a set that does not match it, or NULL to skip the check. An empty
 *   string is refused, since no set answers it: the commitment is the one of a describe, or the check is skipped
 * @param out_json receives the tx set of the signed transactions, a JSON object with its "txs" and its hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_sign_txs(monero_wallet* wallet, const char* unsigned_tx_hex, const char* expected_commitment, char** out_json);

/**
 * Describe a transaction set with unsigned or multisig hex as structured transactions. Only the hex
 * of the set is read, so the output of monero_wallet_create_txs() can be passed as it is.
 *
 * @param wallet is the wallet handle
 * @param tx_set_json is the JSON-serialized monero_tx_set, with its unsignedTxHex or multisigTxHex, or the tx sets with one set
 * @param out_json receives the tx set of the structured transactions, a JSON object with its "txs" and its hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_describe_tx_set(monero_wallet* wallet, const char* tx_set_json, char** out_json);

/**
 * Describe an unsigned transaction set as structured transactions. It is monero_wallet_describe_tx_set() for a set that has only its
 * unsigned hex, so a program that has the hex needs no JSON to describe it.
 *
 * @param wallet is the wallet handle
 * @param unsigned_tx_hex is the unsigned transaction hex, from a view-only wallet
 * @param out_json receives the tx set of the structured transactions, a JSON object with its "txs" and its hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_describe_unsigned_tx_set(monero_wallet* wallet, const char* unsigned_tx_hex, char** out_json);

/**
 * Describe a multisig transaction set as structured transactions. It is monero_wallet_describe_tx_set() for a set that has only its
 * multisig hex.
 *
 * @param wallet is the wallet handle
 * @param multisig_tx_hex is the multisig transaction hex, from monero_wallet_create_txs() of a multisig wallet
 * @param out_json receives the tx set of the structured transactions, a JSON object with its "txs" and its hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_describe_multisig_tx_set(monero_wallet* wallet, const char* multisig_tx_hex, char** out_json);

/**
 * Sweep an output with a given key image into the wallet.
 *
 * @param wallet is the wallet handle
 * @param config_json is the JSON-serialized monero_tx_config of the sweep
 * @param out_json receives the tx set of the transaction, a JSON object with its "txs" and its hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_sweep_output(monero_wallet* wallet, const char* config_json, char** out_json);

/**
 * Sweep the unmixable dust outputs back to the wallet, so they are easier to spend and mix.
 *
 * @param wallet is the wallet handle
 * @param relay is true to relay the transactions
 * @param out_json receives the tx set of the transactions, a JSON object with its "txs" and its hex, or {} if there is no dust. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_sweep_dust(monero_wallet* wallet, bool relay, char** out_json);

/**
 * Sweep the unlocked funds of the wallet.
 *
 * @param wallet is the wallet handle
 * @param config_json is the JSON-serialized monero_tx_config of the sweep
 * @param out_json receives {"txSets":[...]}, the tx sets of the transactions, each with its "txs" and its hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_sweep_unlocked(monero_wallet* wallet, const char* config_json, char** out_json);

/**
 * Move the wallet files to another path. The wallet is saved there with the new password.
 *
 * @param wallet is the wallet handle
 * @param path is the new path of the wallet file
 * @param password is the new password of the wallet files
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_move_to(monero_wallet* wallet, const char* path, const char* password);

/**
 * Create a payment URI from a transaction config.
 *
 * @param wallet is the wallet handle
 * @param config_json is the JSON-serialized monero_tx_config
 * @param out_uri receives the payment URI. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_payment_uri(monero_wallet* wallet, const char* config_json, char** out_uri);

/**
 * Parse a payment URI into a transaction config.
 *
 * @param wallet is the wallet handle
 * @param uri is the payment URI
 * @param out_json receives the JSON-serialized monero_tx_config. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_parse_payment_uri(monero_wallet* wallet, const char* uri, char** out_json);

/**
 * Get the secret key of a transaction from its hash.
 *
 * @param wallet is the wallet handle
 * @param tx_hash is the hash of the transaction
 * @param out_key receives the secret key. Free with monero_utils_free_secret()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_tx_key(monero_wallet* wallet, const char* tx_hash, char** out_key);

/**
 * Check a transaction in the blockchain with its secret key. A key that is not the one of the
 * transaction, or a transaction that paid the address nothing, is not an error: the check says it is
 * not good and how much the address received.
 *
 * @param wallet is the wallet handle
 * @param tx_hash is the hash of the transaction
 * @param tx_key is the secret key of the transaction
 * @param address is the destination address of the transaction
 * @param out_json receives the JSON-serialized monero_check_tx. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_check_tx_key(monero_wallet* wallet, const char* tx_hash, const char* tx_key, const char* address, char** out_json);

/**
 * Get a signature that proves a transaction sent to an address.
 *
 * @param wallet is the wallet handle
 * @param tx_hash is the hash of the transaction
 * @param address is the destination address of the transaction
 * @param message is a message to include in the signature. NULL or "" for none
 * @param out_signature receives the signature. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_tx_proof(monero_wallet* wallet, const char* tx_hash, const char* address, const char* message, char** out_signature);

/**
 * Check a transaction proof, the signature made by monero_wallet_get_tx_proof().
 *
 * @param wallet is the wallet handle
 * @param tx_hash is the hash of the transaction
 * @param address is the destination address of the transaction
 * @param message is the message included in the signature. NULL or "" for none
 * @param signature is the signature to check
 * @param out_json receives the JSON-serialized monero_check_tx. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_check_tx_proof(monero_wallet* wallet, const char* tx_hash, const char* address, const char* message, const char* signature, char** out_json);

/**
 * Get a signature that proves a spend of a transaction. It doesn't need the destination address.
 *
 * @param wallet is the wallet handle
 * @param tx_hash is the hash of the transaction
 * @param message is a message to include in the signature. NULL or "" for none
 * @param out_signature receives the signature. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_spend_proof(monero_wallet* wallet, const char* tx_hash, const char* message, char** out_signature);

/**
 * Check a spend proof, the signature made by monero_wallet_get_spend_proof().
 *
 * @param wallet is the wallet handle
 * @param tx_hash is the hash of the transaction
 * @param message is the message included in the signature. NULL or "" for none
 * @param signature is the signature to check
 * @param out_good receives true if the signature is good
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_check_spend_proof(monero_wallet* wallet, const char* tx_hash, const char* message, const char* signature, bool* out_good);

/**
 * Get a signature that proves the whole balance of the wallet.
 *
 * @param wallet is the wallet handle
 * @param message is a message to include in the signature. NULL or "" for none
 * @param out_signature receives the signature. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_reserve_proof_wallet(monero_wallet* wallet, const char* message, char** out_signature);

/**
 * Get a signature that proves an amount available in an account.
 *
 * @param wallet is the wallet handle
 * @param account_idx is the index of the account
 * @param amount is the minimum amount to prove, in atomic units
 * @param message is a message to include in the signature. NULL or "" for none
 * @param out_signature receives the signature. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_reserve_proof_account(monero_wallet* wallet, uint32_t account_idx, uint64_t amount, const char* message, char** out_signature);

/**
 * Check a reserve proof, the signature made by monero_wallet_get_reserve_proof_wallet() or monero_wallet_get_reserve_proof_account().
 *
 * @param wallet is the wallet handle
 * @param address is the address of the wallet
 * @param message is the message included in the signature. NULL or "" for none
 * @param signature is the signature to check
 * @param out_json receives the JSON-serialized monero_check_reserve. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_check_reserve_proof(monero_wallet* wallet, const char* address, const char* message, const char* signature, char** out_json);

// ------------------------------- MULTISIG ----------------------------------
// the multisig hex is shared between the participants, in the order they were made

/**
 * Check if importing multisig data is needed for a correct balance.
 *
 * @param wallet is the wallet handle
 * @param out_needed receives true if the import is needed
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_is_multisig_import_needed(monero_wallet* wallet, bool* out_needed);

/**
 * Get the multisig info of the wallet. "isReady", "threshold" and "numParticipants" are false and 0 for a wallet that is not
 * multisig.
 *
 * @param wallet is the wallet handle
 * @param out_json receives the JSON-serialized monero_multisig_info. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_get_multisig_info(monero_wallet* wallet, char** out_json);

/**
 * Get the multisig hex to share with the participants, to start making a multisig wallet.
 *
 * @param wallet is the wallet handle
 * @param out_multisig_hex receives the hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_prepare_multisig(monero_wallet* wallet, char** out_multisig_hex);

/**
 * Make the wallet multisig from the multisig hex of the other participants.
 *
 * @param wallet is the wallet handle
 * @param multisig_hexes are the multisig hex of each participant
 * @param num_multisig_hexes is the number of elements in multisig_hexes
 * @param threshold is the number of signatures needed to sign a transfer
 * @param password is the password of the wallet
 * @param out_multisig_hex receives the hex to share with the participants, if another round is needed. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_make_multisig(monero_wallet* wallet, const char* const* multisig_hexes, size_t num_multisig_hexes, int32_t threshold, const char* password, char** out_multisig_hex);

/**
 * Exchange the multisig hex with the other participants. Repeat it with the new multisig hex of each
 * participant until the result has an address. A 2 of 3 wallet needs two exchanges after make.
 *
 * @param wallet is the wallet handle
 * @param multisig_hexes are the multisig hex of each participant
 * @param num_multisig_hexes is the number of elements in multisig_hexes
 * @param password is the password of the wallet
 * @param out_json receives the JSON-serialized monero_multisig_init_result. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_exchange_multisig_keys(monero_wallet* wallet, const char* const* multisig_hexes, size_t num_multisig_hexes, const char* password, char** out_json);

/**
 * Export the multisig info of the wallet as hex, for the other participants.
 *
 * @param wallet is the wallet handle
 * @param out_multisig_hex receives the hex. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_export_multisig_hex(monero_wallet* wallet, char** out_multisig_hex);

/**
 * Import the multisig info of the other participants, as hex.
 *
 * @param wallet is the wallet handle
 * @param multisig_hexes are the multisig hex of each participant
 * @param num_multisig_hexes is the number of elements in multisig_hexes
 * @param refresh_after_import is true to refresh the wallet after the import
 * @param out_num_imported receives the number of imported outputs
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_import_multisig_hex(monero_wallet* wallet, const char* const* multisig_hexes, size_t num_multisig_hexes, bool refresh_after_import, int32_t* out_num_imported);

/**
 * Sign multisig transactions, given as the hex shared when they were created.
 *
 * @param wallet is the wallet handle
 * @param multisig_tx_hex is the multisig transaction hex
 * @param out_json receives the JSON-serialized monero_multisig_sign_result. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_sign_multisig_tx_hex(monero_wallet* wallet, const char* multisig_tx_hex, char** out_json);

/**
 * Submit signed multisig transactions, given as hex.
 *
 * @param wallet is the wallet handle
 * @param signed_multisig_tx_hex is the signed multisig transaction hex, from monero_wallet_sign_multisig_tx_hex()
 * @param out_json receives a JSON array of the hashes of the submitted transactions. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_submit_multisig_tx_hex(monero_wallet* wallet, const char* signed_multisig_tx_hex, char** out_json);

// -------------------------------- RPC WALLETS --------------------------------
// a wallet on a monero-wallet-rpc server. It has the same handle as the other wallets, so the
// methods above work on it. The functions below need an RPC wallet and fail for the others

/**
 * Connect to a monero-wallet-rpc server through a shared connection, with its proxy, timeout
 * and TLS settings. No wallet is open until monero_wallet_rpc_open_wallet() or
 * monero_wallet_rpc_create_wallet(). Free the handle with monero_wallet_free().
 *
 * @param connection is the connection to the server. It can be freed after the call
 * @param out_wallet receives the handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_connect(monero_rpc_connection* connection, monero_wallet** out_wallet);

/**
 * Open a wallet on the server of an RPC wallet.
 *
 * @param wallet is the wallet handle of an RPC wallet
 * @param name is the name of the wallet on the server
 * @param wallet_password is the password of the wallet. NULL or "" for none
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_open_wallet(monero_wallet* wallet, const char* name, const char* wallet_password);

/**
 * Create a wallet on the server of an RPC wallet and open it. A config with a seed restores the
 * wallet from the seed, a config with keys restores it from the keys, and a config with neither
 * creates a random wallet. The server has its own network, so the config has no network type.
 *
 * @param wallet is the wallet handle of an RPC wallet
 * @param config_json is the JSON-serialized monero_wallet_config, with the wallet name in "path"
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_create_wallet(monero_wallet* wallet, const char* config_json);

/**
 * Open a wallet on a monero-wallet-rpc server. Free the handle with monero_wallet_free().
 *
 * @param uri is the URI of the server
 * @param username is the username of the server. NULL or "" for none
 * @param password is the password of the server. NULL or "" for none
 * @param name is the name of the wallet on the server
 * @param wallet_password is the password of the wallet. NULL or "" for none
 * @param out_wallet receives the handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_open(const char* uri, const char* username, const char* password, const char* name, const char* wallet_password, monero_wallet** out_wallet);

/**
 * Create a random wallet on a monero-wallet-rpc server. Free the handle with monero_wallet_free().
 *
 * @param uri is the URI of the server
 * @param username is the username of the server. NULL or "" for none
 * @param password is the password of the server. NULL or "" for none
 * @param name is the name of the new wallet on the server
 * @param wallet_password is the password of the wallet. NULL or "" for none
 * @param language is the seed language. NULL for English
 * @param out_wallet receives the handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_create_random(const char* uri, const char* username, const char* password, const char* name, const char* wallet_password, const char* language, monero_wallet** out_wallet);

/**
 * Restore a wallet from its mnemonic seed on a monero-wallet-rpc server. Free the handle with monero_wallet_free().
 *
 * @param uri is the URI of the server
 * @param username is the username of the server. NULL or "" for none
 * @param password is the password of the server. NULL or "" for none
 * @param name is the name of the new wallet on the server
 * @param wallet_password is the password of the wallet. NULL or "" for none
 * @param seed is the mnemonic seed, at most 4096 bytes
 * @param seed_offset is the passphrase that extends the seed. NULL or "" for none
 * @param restore_height is the first block to scan. 0 scans from the genesis block
 * @param language is the seed language. NULL for English
 * @param out_wallet receives the handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_create_from_seed(const char* uri, const char* username, const char* password, const char* name, const char* wallet_password, const char* seed, const char* seed_offset, uint64_t restore_height, const char* language, monero_wallet** out_wallet);

/**
 * Restore a wallet from its keys on a monero-wallet-rpc server. Without a private spend key the wallet is view-only.
 * Free the handle with monero_wallet_free().
 *
 * @param uri is the URI of the server
 * @param username is the username of the server. NULL or "" for none
 * @param password is the password of the server. NULL or "" for none
 * @param name is the name of the new wallet on the server
 * @param wallet_password is the password of the wallet. NULL or "" for none
 * @param address is the primary address
 * @param private_view_key is the private view key, in hex
 * @param private_spend_key is the private spend key, in hex. NULL or "" for a view-only wallet
 * @param restore_height is the first block to scan. 0 scans from the genesis block
 * @param language is the seed language. NULL for English
 * @param out_wallet receives the handle
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_create_from_keys(const char* uri, const char* username, const char* password, const char* name, const char* wallet_password, const char* address, const char* private_view_key, const char* private_spend_key, uint64_t restore_height, const char* language, monero_wallet** out_wallet);

/**
 * Save and close the wallet and stop the monero-wallet-rpc server. Calls on the handle fail afterwards.
 *
 * @param wallet is the wallet handle of an RPC wallet
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_stop(monero_wallet* wallet);

/**
 * Get the seed languages that the monero-wallet-rpc server supports.
 *
 * @param wallet is the wallet handle of an RPC wallet
 * @param out_json receives a JSON array of language names. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_get_seed_languages(monero_wallet* wallet, char** out_json);

/**
 * Get the connection to the monero-wallet-rpc server.
 *
 * @param wallet is the wallet handle of an RPC wallet
 * @param out_json receives the JSON-serialized monero_rpc_connection. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_get_connection(monero_wallet* wallet, char** out_json);

/**
 * Set how often the RPC wallet polls the server for changes. Polling starts with the first call.
 *
 * @param wallet is the wallet handle of an RPC wallet
 * @param period_ms is the poll period in milliseconds, from 1 to 2147483647. A period of 0 would poll again at once, over and over
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_set_poll_period(monero_wallet* wallet, uint64_t period_ms);

/**
 * Get the balances of an account or a subaddress, from the server.
 *
 * @param wallet is the wallet handle of an RPC wallet
 * @param account_idx is the account index. NULL for none
 * @param subaddress_idx is the subaddress index within the account. NULL for none
 * @param out_json receives the JSON-serialized monero_subaddress with the balances, or the string null if the server has none. Free with monero_utils_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_get_balances(monero_wallet* wallet, const uint32_t* account_idx, const uint32_t* subaddress_idx, char** out_json);

/**
 * Set the daemon connection of an RPC wallet, with the SSL options of the connection.
 *
 * @param wallet is the wallet handle of an RPC wallet
 * @param connection_json is the JSON-serialized monero_rpc_connection of the daemon
 * @param is_trusted is true if the daemon is trusted
 * @param ssl_options_json is the JSON-serialized ssl_options. NULL or empty for none
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_rpc_set_daemon_connection(monero_wallet* wallet, const char* connection_json, bool is_trusted, const char* ssl_options_json);

// -------------------------------- LIGHT WALLETS --------------------------------
// a wallet that syncs from a light wallet server (monero-lws), never from a daemon. It has the
// same handle as the other wallets, so the functions above work on it. It lives in memory, so
// monero_wallet_close() with save fails, and its server is the connection of the call that makes
// it: a light wallet can not switch servers

/**
 * Create a light wallet and register its address with its light wallet server. The wallet is
 * restored from its seed if the config has one, from its keys if it has the address or the
 * private keys, and has a new random seed otherwise. A wallet that the server already has fails.
 *
 * The fields of the JSON, all optional but networkType, and the ones that are null are ignored:
 * - networkType: a monero_utils_network_type. 3 is regtest
 * - seed, seedOffset: the mnemonic to restore, and its offset
 * - primaryAddress, privateViewKey, privateSpendKey: the keys to restore. The spend key can be
 *   left out for a view-only wallet
 * - restoreHeight: the first block to scan. Without it the wallet scans from the height that the
 *   server has for the address, and a new address scans from 0
 * - language: the seed language, English by default
 * - accountLookahead, subaddressLookahead: the accounts and the subaddresses of each that the
 *   wallet scans. Both or none
 *
 * A seed and keys together fail, and so does "server": a light wallet has no daemon. "path" and
 * "password" have no effect, since the wallet has no files, and a multisig wallet is not
 * supported.
 *
 * @param config_json is the JSON-serialized monero_wallet_config
 * @param connection is the connection to the light wallet server. It can be freed after the call
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_light_create(const char* config_json, monero_rpc_connection* connection, monero_wallet** out_wallet);

/**
 * Open a light wallet from its light wallet server: a config with a seed restores the wallet
 * from the seed, a config with its keys restores it from them, and a config with neither fails.
 * The address is registered with the server again, so a wallet that monero_wallet_light_create()
 * refused because the server has it opens here. The wallet lives in memory, so supply the
 * restore height of its first scan, which no file keeps.
 *
 * @param config_json is the JSON-serialized monero_wallet_config, with the fields of monero_wallet_light_create()
 * @param connection is the connection to the light wallet server. It can be freed after the call
 * @param out_wallet receives the handle, released with monero_wallet_free()
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_light_open(const char* config_json, monero_rpc_connection* connection, monero_wallet** out_wallet);

/**
 * Check if a light wallet server has a wallet. The config needs a seed, or the primary address
 * and the private view key, and a seed is read as the address and the view key that it gives.
 * A wallet that the server doesn't have is not an error, which a server that does not answer also
 * answers: the false does not say which.
 *
 * @param config_json is the JSON-serialized monero_wallet_config, with the fields of monero_wallet_light_create()
 * @param connection is the connection to the light wallet server. It can be freed after the call
 * @param out_exists receives true if the server has the wallet, and false when it does not or when the server does not answer
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_light_wallet_exists(const char* config_json, monero_rpc_connection* connection, bool* out_exists);

/**
 * Get the number of candidate spends that the last sync of a light wallet could not verify,
 * which is greater than zero only for a view-only wallet without imported key images. While it
 * is not zero, the total sent and the balances are the ones of the server, which the wallet
 * can not refine.
 *
 * @param wallet is the wallet handle of a light wallet
 * @param out_count receives the number of unrefined spends
 * @return MONERO_OK or MONERO_ERROR
 */
MONERO_EXPORT monero_result monero_wallet_light_get_unrefined_spend_count(monero_wallet* wallet, uint64_t* out_count);

#ifdef __cplusplus
}
#endif

#endif // MONERO_C_WALLET_H
