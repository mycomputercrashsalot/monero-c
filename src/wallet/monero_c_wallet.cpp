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

#include "wallet/monero_c_wallet.h"
#include "common/monero_c_common.h"
#include "common/monero_c_umask.h"
#include "wallet/monero_wallet_full.h"
#include "wallet/monero_wallet_keys.h"
#include "wallet/monero_wallet_light.h"
#include "wallet/monero_wallet_rpc.h"
#include "utils/gen_utils.h"
#include "utils/monero_utils.h"

#include "misc_language.h"
#include "rapidjson/document.h"
#include "rapidjson/stringbuffer.h"
#include "rapidjson/writer.h"

#include <algorithm>
#include <boost/optional.hpp>
#include <boost/property_tree/ptree.hpp>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <map>
#include <mutex>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#if defined(__unix__) || defined(__APPLE__) || defined(__ANDROID__)
#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>
#endif

using monero_c::array_of;
using monero_c::check_json_depth;
using monero_c::check_mnemonic_length;
using monero_c::check_period_ms;
using monero_c::check_timeout_ms;
using monero_c::dup_array;
using monero_c::dup_buffer;
using monero_c::dup_secret;
using monero_c::dup_string;
using monero_c::guard;
using monero_c::json_of_list;
using monero_c::json_of_strings;
using monero_c::network_of;
using monero_c::optional_of;
using monero_c::require;
using monero_c::reset_out;
using monero_c::safe_str;
using monero_c::set_last_error;
using monero_c::string_array;

// holds the base class, so full and keys-only wallets share one handle type
// monero-cpp has `using namespace monero`, so the C wallet names are written with ::
struct monero_wallet {
  std::shared_ptr<monero::monero_wallet> wallet;
  bool regtest = false;  // monero-cpp has no regtest network, so the handle keeps the flag
};

namespace {

// the JSON that a listener gets for an output, in the shape of the results of monero_wallet_get_outputs(): the output in its tx, and the
// tx in its block, as {"blocks":[...]}. monero-cpp builds a tx for each notification, and the output points to it. The JSON has a copy
// that keeps the fields that the notification knows, the hash, the version, the unlock time, the extra, the miner flag and the flags of
// the tx, the height of its block when it has one, and the output with its amount and its indices, as a received output, or as an input
// if it is spent. The copies have no parents, so there is nothing to release, and the models of monero-cpp stay as they are
std::string json_of_notification(const monero::monero_output_wallet& output, bool spent) {
  std::shared_ptr<monero::monero_block> block = std::make_shared<monero::monero_block>();
  std::shared_ptr<monero::monero_tx_wallet> tx = std::make_shared<monero::monero_tx_wallet>();
  std::shared_ptr<monero::monero_output_wallet> copy = std::make_shared<monero::monero_output_wallet>();
  copy->m_amount = output.m_amount;
  copy->m_account_index = output.m_account_index;
  copy->m_subaddress_index = output.m_subaddress_index;
  copy->m_index = output.m_index;
  copy->m_stealth_public_key = output.m_stealth_public_key;
  copy->m_key_image = output.m_key_image;
  copy->m_is_spent = output.m_is_spent;
  copy->m_is_frozen = output.m_is_frozen;
  if (output.m_tx != nullptr) {
    tx->m_hash = output.m_tx->m_hash;
    tx->m_version = output.m_tx->m_version;
    tx->m_unlock_time = output.m_tx->m_unlock_time;
    tx->m_extra = output.m_tx->m_extra;
    tx->m_is_miner_tx = output.m_tx->m_is_miner_tx;
    tx->m_is_confirmed = output.m_tx->m_is_confirmed;
    tx->m_in_tx_pool = output.m_tx->m_in_tx_pool;
    std::shared_ptr<monero::monero_tx_wallet> source = std::dynamic_pointer_cast<monero::monero_tx_wallet>(output.m_tx);
    if (source != nullptr) tx->m_is_locked = source->m_is_locked;
    if (output.m_tx->m_block != nullptr) {
      block->m_height = output.m_tx->m_block->m_height;
      block->m_timestamp = output.m_tx->m_block->m_timestamp;
    }
  }
  (spent ? tx->m_inputs : tx->m_outputs).push_back(copy);
  block->m_txs.push_back(tx);
  return "{\"blocks\":[" + block->serialize() + "]}";
}

// a listener that a wait registers to learn of the next block. It lives on the stack of the wait, and the condition has a predicate, so a
// block that comes before the wait starts is not lost
class next_block_waiter : public monero::monero_wallet_listener {
public:
  void on_new_block(uint64_t height) override {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      height_ = height;
      ready_ = true;
    }
    condition_.notify_all();
  }

  // returns true and the height if a block came within the timeout
  bool wait(std::chrono::milliseconds timeout, uint64_t& height) {
    std::unique_lock<std::mutex> lock(mutex_);
    bool arrived = condition_.wait_for(lock, timeout, [this] { return ready_; });
    height = arrived ? height_ : 0;
    return arrived;
  }

private:
  std::mutex mutex_;
  std::condition_variable condition_;
  bool ready_ = false;
  uint64_t height_ = 0;
};

// removes a listener when the wait ends, whichever way. A destructor can't let remove_listener() throw
struct wallet_listener_removal {
  monero::monero_wallet& wallet;
  monero::monero_wallet_listener& listener;

  ~wallet_listener_removal() {
    try {
      wallet.remove_listener(listener);
    } catch (...) {
    }
  }
};

// the kinds of event that the queue of a listener keeps in different ways. A sync progress and a balance are replaced by the newest, since an
// older one says nothing more. A new block is kept for each block, up to a limit, so a program that falls behind during a long sync
// doesn't make the queue grow with every block of the chain: past the limit the oldest ones are dropped. An output is never dropped
enum event_kind { EVENT_SYNC_PROGRESS = 1, EVENT_NEW_BLOCK, EVENT_BALANCES_CHANGED, EVENT_OUTPUT };
const size_t MAX_PENDING_NEW_BLOCKS = 100000;

// forwards the wallet's notifications to the C callbacks of a listener. monero-cpp calls it with its own locks held, and a sync waits for the
// call, so it only puts the event in a queue, and a thread of the listener calls the callbacks, with no lock held. What an event needs from
// the arguments of monero-cpp, which are valid only during the call, is copied into it
class wallet_listener_adapter : public monero::monero_wallet_listener {
public:
  monero_wallet_listener_callbacks callbacks = {};
  std::shared_ptr<monero_c::event_queue> queue = std::make_shared<monero_c::event_queue>();

  ~wallet_listener_adapter() { queue->stop(); }

  void on_sync_progress(uint64_t height, uint64_t start_height, uint64_t end_height, double percent_done, const std::string& message) override {
    if (callbacks.on_sync_progress == nullptr) return;
    monero_wallet_listener_callbacks c = callbacks;
    queue->post(EVENT_SYNC_PROGRESS, 1, [c, height, start_height, end_height, percent_done, message] {
      c.on_sync_progress(c.user_data, height, start_height, end_height, percent_done, message.c_str());
    });
  }

  void on_new_block(uint64_t height) override {
    if (callbacks.on_new_block == nullptr) return;
    monero_wallet_listener_callbacks c = callbacks;
    queue->post(EVENT_NEW_BLOCK, MAX_PENDING_NEW_BLOCKS, [c, height] { c.on_new_block(c.user_data, height); });
  }

  void on_balances_changed(uint64_t new_balance, uint64_t new_unlocked_balance) override {
    if (callbacks.on_balances_changed == nullptr) return;
    monero_wallet_listener_callbacks c = callbacks;
    queue->post(EVENT_BALANCES_CHANGED, 1, [c, new_balance, new_unlocked_balance] { c.on_balances_changed(c.user_data, new_balance, new_unlocked_balance); });
  }

  void on_output_received(const monero::monero_output_wallet& output) override {
    if (callbacks.on_output_received == nullptr) return;
    monero_wallet_listener_callbacks c = callbacks;
    std::string json = json_of_notification(output, false);
    queue->post(EVENT_OUTPUT, 0, [c, json] { c.on_output_received(c.user_data, json.c_str()); });
  }

  void on_output_spent(const monero::monero_output_wallet& output) override {
    if (callbacks.on_output_spent == nullptr) return;
    monero_wallet_listener_callbacks c = callbacks;
    std::string json = json_of_notification(output, true);
    queue->post(EVENT_OUTPUT, 0, [c, json] { c.on_output_spent(c.user_data, json.c_str()); });
  }
};

// what a C listener handle stands for. The handle owns it with a shared pointer, and so does every call that reaches it through monero-cpp, which
// only knows the address of the adapter: a call such as monero_wallet_remove_listeners() and a sync that waits for the callbacks find the listeners of
// a wallet by that address, and monero_wallet_listener_free() on another thread must not free what they are using
struct wallet_listener_core {
  wallet_listener_adapter adapter;
  std::weak_ptr<monero::monero_wallet> registered_with;
  std::mutex registration_mutex;  // guards registered_with, never held across a monero-cpp call
  ::monero_wallet_listener* handle = nullptr;  // the handle of the program, guarded by live_listeners_mutex() and null once it is freed
};

std::mutex& live_listeners_mutex() {
  static std::mutex mutex;
  return mutex;
}

// the listeners that have a handle, by the address of their adapter
std::map<const monero::monero_wallet_listener*, std::weak_ptr<wallet_listener_core>>& live_listeners() {
  static std::map<const monero::monero_wallet_listener*, std::weak_ptr<wallet_listener_core>> listeners;
  return listeners;
}

// the listener that monero-cpp gives by its address, or null if it is not a C listener or its handle was freed
std::shared_ptr<wallet_listener_core> core_of(const monero::monero_wallet_listener* listener) {
  std::lock_guard<std::mutex> lock(live_listeners_mutex());
  auto found = live_listeners().find(listener);
  return found == live_listeners().end() ? nullptr : found->second.lock();
}

// the handle that the program holds for the listener that monero-cpp gives by its address, or null if it is not a C listener or its handle was freed
::monero_wallet_listener* handle_of(const monero::monero_wallet_listener* listener) {
  std::lock_guard<std::mutex> lock(live_listeners_mutex());
  auto found = live_listeners().find(listener);
  if (found == live_listeners().end()) return nullptr;
  std::shared_ptr<wallet_listener_core> core = found->second.lock();
  return core != nullptr ? core->handle : nullptr;
}

// the queues of the C listeners that a wallet has now
std::vector<std::shared_ptr<monero_c::event_queue>> queues_of(monero::monero_wallet& wallet) {
  std::vector<std::shared_ptr<monero_c::event_queue>> queues;
  try {
    for (monero::monero_wallet_listener* listener : wallet.get_listeners()) {
      std::shared_ptr<wallet_listener_core> core = core_of(listener);
      if (core != nullptr) queues.push_back(core->adapter.queue);
    }
  } catch (...) {
    // a wallet that is closed, or that has no listeners to list, has no callbacks to wait for
  }
  return queues;
}

// when a call that feeds the listeners of a wallet ends, whichever way, waits for the callbacks that it caused, so a program that gets the
// result of a sync or a close has had the callbacks of it. A callback that makes the call doesn't wait for its own listener
class callbacks_flush {
public:
  callbacks_flush(monero::monero_wallet& wallet, const std::shared_ptr<monero_c::event_queue>& extra) : queues_(queues_of(wallet)) {
    if (extra != nullptr && std::find(queues_.begin(), queues_.end(), extra) == queues_.end()) queues_.push_back(extra);
  }
  ~callbacks_flush() {
    for (const std::shared_ptr<monero_c::event_queue>& queue : queues_) queue->flush();
  }
  callbacks_flush(const callbacks_flush&) = delete;
  callbacks_flush& operator=(const callbacks_flush&) = delete;

private:
  std::vector<std::shared_ptr<monero_c::event_queue>> queues_;
};

// copies a mnemonic argument, which can't be longer than a valid one
std::string mnemonic_of(const char* mnemonic) {
  std::string text(mnemonic);
  check_mnemonic_length(text);
  return text;
}

// monero-cpp reads most fields with get(), so every field is set, empty when unused
monero::monero_wallet_config make_config(const char* path, const char* password, int32_t network_type, const char* language) {
  monero::monero_wallet_config config;
  config.m_path = safe_str(path);
  config.m_password = safe_str(password);
  config.m_network_type = network_of<monero::monero_network_type>(network_type);
  std::string language_str = safe_str(language);
  config.m_language = language_str.empty() ? std::string("English") : language_str;
  config.m_server = nullptr;
  config.m_is_trusted_daemon = false;
  config.m_seed = std::string();
  config.m_seed_offset = std::string();
  config.m_primary_address = std::string();
  config.m_private_view_key = std::string();
  config.m_private_spend_key = std::string();
  config.m_is_multisig = false;
  config.m_regtest = network_type == MONERO_UTILS_NETWORK_REGTEST;
  return config;
}

void wipe(boost::optional<std::string>& value) noexcept {
  if (value != boost::none) monero_c::wipe(*value);
}

// wipes the secrets of a wallet config when the call ends, whichever way it ends. The config is the copy that monero-c makes of the
// arguments, and monero-cpp makes its own for the wallet it creates
struct config_wipe {
  monero::monero_wallet_config& config;

  explicit config_wipe(monero::monero_wallet_config& c) : config(c) {}
  ~config_wipe() {
    wipe(config.m_password);
    wipe(config.m_seed);
    wipe(config.m_seed_offset);
    wipe(config.m_private_view_key);
    wipe(config.m_private_spend_key);
  }
  config_wipe(const config_wipe&) = delete;
  config_wipe& operator=(const config_wipe&) = delete;
};

void make_wallet_files_private(const std::string& path) {
#if defined(__unix__) || defined(__APPLE__) || defined(__ANDROID__)
  if (path.empty()) return;
  const std::string keys_path = path + ".keys";
  std::error_code keys_error;
  if (::chmod(keys_path.c_str(), S_IRUSR | S_IWUSR) != 0) keys_error = std::error_code(errno, std::generic_category());
  std::error_code wallet_error;
  if (::chmod(path.c_str(), S_IRUSR | S_IWUSR) != 0) wallet_error = std::error_code(errno, std::generic_category());
  if (keys_error) throw std::system_error(keys_error, "cannot set wallet keys file permissions to 0600: " + keys_path);
  if (wallet_error) throw std::system_error(wallet_error, "cannot set wallet file permissions to 0600: " + path);
#else
  (void) path;
#endif
}

// a wallet that was made by another program, or with a umask that left its files open, has files that the group and the others can read. Opening
// it takes that permission away from the cache and the keys file that the caller owns (the others are not its to change), and keeps the rest
// of the mode as it is. It doesn't fail the call: a file system with no permissions, or a file that can't be changed, opens as it did
void tighten_wallet_files(const std::string& path) {
#if defined(__unix__) || defined(__APPLE__) || defined(__ANDROID__)
  if (path.empty()) return;
  const std::string files[] = {path, path + ".keys"};
  for (const std::string& file : files) {
    struct stat info;
    if (::stat(file.c_str(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::geteuid()) continue;
    if ((info.st_mode & (S_IRWXG | S_IRWXO)) == 0) continue;
    (void) ::chmod(file.c_str(), info.st_mode & ~static_cast<mode_t>(S_IRWXG | S_IRWXO));
  }
#else
  (void) path;
#endif
}

void make_wallet_files_private(monero::monero_wallet& wallet) {
  monero::monero_wallet_full* full_wallet = dynamic_cast<monero::monero_wallet_full*>(&wallet);
  if (full_wallet != nullptr) make_wallet_files_private(full_wallet->get_path());
}

struct json_strings_wipe {
  rapidjson::Document& document;

  ~json_strings_wipe() { monero_c::wipe_json_strings(document); }
};

void property_tree_of(const rapidjson::Value& value, boost::property_tree::ptree& tree) {
  if (value.IsObject()) {
    for (auto it = value.MemberBegin(); it != value.MemberEnd(); ++it) {
      boost::property_tree::ptree child;
      property_tree_of(it->value, child);
      tree.push_back(std::make_pair(std::string(it->name.GetString(), it->name.GetStringLength()), std::move(child)));
    }
  } else if (value.IsArray()) {
    for (const auto& item : value.GetArray()) {
      boost::property_tree::ptree child;
      property_tree_of(item, child);
      tree.push_back(std::make_pair(std::string(), std::move(child)));
    }
  } else if (value.IsString()) {
    tree.data().assign(value.GetString(), value.GetStringLength());
  } else if (value.IsBool()) {
    tree.data() = value.GetBool() ? "true" : "false";
  } else if (value.IsNumber()) {
    rapidjson::StringBuffer buffer;
    rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
    value.Accept(writer);
    tree.data().assign(buffer.GetString(), buffer.GetSize());
  }
}

void wipe_property_tree(boost::property_tree::ptree& tree) noexcept {
  monero_c::wipe(tree.data());
  for (auto& child : tree) wipe_property_tree(child.second);
}

struct property_tree_wipe {
  boost::property_tree::ptree& tree;

  ~property_tree_wipe() { wipe_property_tree(tree); }
};

// a new wallet starts from an estimate of the current date, which is past the height of a regtest chain. The keys file holds the
// height, and store() doesn't write that file, but a password does, so the same one is set again
void restart_from_genesis(monero::monero_wallet_full& wallet, const std::string& password) {
  wallet.set_restore_height(0);
  if (!wallet.get_path().empty()) wallet.change_password(password, password);
}

// takes ownership of a wallet returned by monero-cpp, created or opened on network_type
::monero_wallet* wrap(std::unique_ptr<monero::monero_wallet> wallet, int32_t network_type) {
  std::unique_ptr<::monero_wallet> handle(new ::monero_wallet());
  handle->wallet = std::shared_ptr<monero::monero_wallet>(std::move(wallet));
  handle->regtest = network_type == MONERO_UTILS_NETWORK_REGTEST;
  return handle.release();
}

// monero-cpp's signature key enum has the same values as the C enum
monero::monero_message_signature_type to_signature_type(int32_t signature_type) {
  if (signature_type < MONERO_MESSAGE_SIGN_WITH_SPEND_KEY || signature_type > MONERO_MESSAGE_SIGN_WITH_VIEW_KEY) throw std::invalid_argument("unknown signature type");
  return static_cast<monero::monero_message_signature_type>(signature_type);
}

// parses a JSON array into one monero-cpp model per element. The message is thrown if json is not an array
template <class T>
std::vector<std::shared_ptr<T>> parse_list(const std::string& json, const char* message) {
  check_json_depth(json);
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !doc.IsArray()) throw std::invalid_argument(message);
  std::vector<std::shared_ptr<T>> items;
  for (const auto& item : doc.GetArray()) {
    rapidjson::StringBuffer buffer;
    rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
    item.Accept(writer);
    items.push_back(T::deserialize(buffer.GetString()));
  }
  return items;
}

std::vector<std::shared_ptr<monero::monero_key_image>> parse_key_images(const std::string& json) {
  return parse_list<monero::monero_key_image>(json, "key images must be a JSON array");
}

// the metadata of a transaction created without relaying. monero-cpp can't deserialize a created transaction
// (it has an outgoingTransfer), so only the metadata is read
std::string tx_metadata_of(const rapidjson::Value& tx) {
  if (!tx.IsObject()) throw std::invalid_argument("tx must be a JSON object");
  auto it = tx.FindMember("metadata");
  if (it == tx.MemberEnd() || !it->value.IsString() || it->value.GetStringLength() == 0) throw std::invalid_argument("tx metadata is not initialized");
  return it->value.GetString();
}

// the txs in what a call that makes txs returns, {"txSets":[{"txs":[...]}]}, in one tx set, {"txs":[...]}, in a list of txs, or one
// tx, so that the result of a creation can be relayed as it is
std::vector<const rapidjson::Value*> txs_in(const rapidjson::Value& root) {
  std::vector<const rapidjson::Value*> txs;
  auto add_set = [&](const rapidjson::Value& set) {
    auto it = set.FindMember("txs");
    if (it == set.MemberEnd() || !it->value.IsArray()) return;
    for (const auto& tx : it->value.GetArray()) txs.push_back(&tx);
  };
  if (root.IsArray()) {
    for (const auto& tx : root.GetArray()) txs.push_back(&tx);
  } else if (root.IsObject()) {
    auto sets = root.FindMember("txSets");
    if (sets != root.MemberEnd() && sets->value.IsArray()) {
      for (const auto& set : sets->value.GetArray()) {
        if (set.IsObject()) add_set(set);
      }
    } else if (root.HasMember("txs")) {
      add_set(root);
    } else {
      txs.push_back(&root);
    }
  }
  return txs;
}

std::string tx_metadata_of_json(const std::string& json) {
  check_json_depth(json);
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !doc.IsObject()) throw std::invalid_argument("tx must be a JSON object");
  std::vector<const rapidjson::Value*> txs = txs_in(doc);
  if (txs.size() != 1) throw std::invalid_argument("the JSON holds " + std::to_string(txs.size()) + " txs, and one can be relayed");
  return tx_metadata_of(*txs[0]);
}

std::vector<std::string> tx_metadatas_of_json(const std::string& json) {
  check_json_depth(json);
  rapidjson::Document doc;
  if (doc.Parse(json.c_str()).HasParseError() || !(doc.IsArray() || (doc.IsObject() && (doc.HasMember("txSets") || doc.HasMember("txs"))))) throw std::invalid_argument("txs must be a JSON array");
  std::vector<std::string> metadatas;
  for (const rapidjson::Value* tx : txs_in(doc)) metadatas.push_back(tx_metadata_of(*tx));
  return metadatas;
}

// parses a JSON object into a monero-cpp model. The name is the argument, for the error message
template <class T>
std::shared_ptr<T> model_json(const char* json, const char* name) {
  const char* p = json;
  while (p != nullptr && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) p++;
  if (p == nullptr || *p != '{') throw std::invalid_argument(std::string(name) + " must be a JSON object");
  std::string text(json);
  check_json_depth(text);
  std::shared_ptr<T> model = T::deserialize(text);
  if (model == nullptr) throw std::invalid_argument(std::string(name) + " must be a JSON object");
  return model;
}

// reads the hex of a tx set and nothing else. monero-cpp can't parse the txs of a set that it created, because of their outgoing
// transfers, and describe_tx_set() only reads the hex, so the set of create_txs() can be passed as it is
std::shared_ptr<monero::monero_tx_set> tx_set_of_hex(const char* json) {
  std::string text(json);
  check_json_depth(text);
  rapidjson::Document doc;
  if (doc.Parse(text.c_str()).HasParseError() || !doc.IsObject()) throw std::invalid_argument("tx_set must be a JSON object");
  // what a call that makes txs returns holds the tx sets, and one of them is described
  const rapidjson::Value* set = &doc;
  auto sets = doc.FindMember("txSets");
  if (sets != doc.MemberEnd()) {
    if (!sets->value.IsArray() || sets->value.Size() != 1 || !sets->value[0].IsObject()) throw std::invalid_argument("txSets must hold one tx set");
    set = &sets->value[0];
  }
  std::shared_ptr<monero::monero_tx_set> tx_set = std::make_shared<monero::monero_tx_set>();
  auto copy_hex = [&](const char* name, boost::optional<std::string>& hex) {
    auto it = set->FindMember(name);
    if (it == set->MemberEnd() || it->value.IsNull()) return;
    if (!it->value.IsString()) throw std::invalid_argument(std::string(name) + " must be a string");
    if (it->value.GetStringLength() > 0) hex = std::string(it->value.GetString(), it->value.GetStringLength());
  };
  copy_hex("unsignedTxHex", tx_set->m_unsigned_tx_hex);
  copy_hex("signedTxHex", tx_set->m_signed_tx_hex);
  copy_hex("multisigTxHex", tx_set->m_multisig_tx_hex);
  return tx_set;
}

// describes a tx set and serializes it, and releases the txs that monero-cpp makes for it, which hold each other
std::string describe_tx_set_json(monero::monero_wallet& wallet, const monero::monero_tx_set& set) {
  monero::monero_tx_set described = wallet.describe_tx_set(set);
  auto free_described = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(described.m_txs); });
  return described.serialize();
}

// monero-cpp reads a null as the text "null", so a caller that writes its unset fields as null would set them
void drop_nulls(rapidjson::Value& object) {
  for (auto it = object.MemberBegin(); it != object.MemberEnd();) {
    if (it->value.IsNull()) it = object.EraseMember(it);
    else ++it;
  }
}

// parses the config of a wallet. monero-cpp has regtest as a flag on mainnet, and the ABI as the network type 3, so the type is
// translated before the parser reads it
std::shared_ptr<monero::monero_wallet_config> wallet_config_of(const char* json) {
  monero_c::secret_string text(json);
  check_json_depth(text.get());
  rapidjson::Document doc;
  json_strings_wipe wipe_doc{doc};
  if (doc.Parse(text.get().c_str()).HasParseError() || !doc.IsObject()) throw std::invalid_argument("config must be a JSON object");
  drop_nulls(doc);
  auto server = doc.FindMember("server");
  if (server != doc.MemberEnd()) {
    if (!server->value.IsObject()) throw std::invalid_argument("server must be a JSON object");
    drop_nulls(server->value);
  }
  auto network = doc.FindMember("networkType");
  if (network != doc.MemberEnd()) {
    if (!network->value.IsInt() || network->value.GetInt() < MONERO_UTILS_NETWORK_MAINNET || network->value.GetInt() > MONERO_UTILS_NETWORK_REGTEST) throw std::invalid_argument("unknown network type");
    if (network->value.GetInt() == MONERO_UTILS_NETWORK_REGTEST) {
      network->value.SetInt(MONERO_UTILS_NETWORK_MAINNET);
      auto regtest = doc.FindMember("regtest");
      if (regtest != doc.MemberEnd()) regtest->value.SetBool(true);
      else doc.AddMember("regtest", true, doc.GetAllocator());
    }
  }
  boost::property_tree::ptree tree;
  property_tree_wipe wipe_tree{tree};
  property_tree_of(doc, tree);
  std::shared_ptr<monero::monero_wallet_config> config = std::make_shared<monero::monero_wallet_config>();
  monero::monero_wallet_config::from_property_tree(tree, config);
  return config;
}

// the JSON of the txs, transfers or outputs of a wallet, with the context that they have: every tx is in its block, which has its height
// and its timestamp, and a transfer or an output is in its tx. A tx that no block holds yet, in the pool or not relayed, is in one block
// that has no height. The helpers of monero-cpp build the blocks of txs and of transfers, and an output is found in its tx
std::string json_of_blocks(const std::vector<std::shared_ptr<monero::monero_block>>& blocks) {
  return "{\"blocks\":" + json_of_list(blocks) + "}";
}

// the tx sets that the txs belong to, each once and in the order of the txs. The calls that make txs return their sets, because the
// hex that signs or relays the txs is in the set
std::vector<std::shared_ptr<monero::monero_tx_set>> tx_sets_of(const std::vector<std::shared_ptr<monero::monero_tx_wallet>>& txs) {
  std::vector<std::shared_ptr<monero::monero_tx_set>> sets;
  for (const std::shared_ptr<monero::monero_tx_wallet>& tx : txs) {
    if (tx->m_tx_set == nullptr) throw std::runtime_error("tx has no tx set");
    if (std::find(sets.begin(), sets.end(), tx->m_tx_set) == sets.end()) sets.push_back(tx->m_tx_set);
  }
  return sets;
}

std::string json_of_tx_sets(const std::vector<std::shared_ptr<monero::monero_tx_set>>& sets) {
  return "{\"txSets\":" + json_of_list(sets) + "}";
}

// the tx set that the txs of one call belong to, as monero-java returns it: the set itself, with its txs and its hex, and {} if the call made
// no txs. monero-cpp makes one set for the txs of create_tx(), create_txs(), sweep_output() and sweep_dust(). Only sweep_unlocked() can make
// more, and it returns {"txSets":[...]}
std::string json_of_tx_set(const std::vector<std::shared_ptr<monero::monero_tx_wallet>>& txs) {
  std::vector<std::shared_ptr<monero::monero_tx_set>> sets = tx_sets_of(txs);
  if (sets.empty()) return "{}";
  if (sets.size() != 1) throw std::runtime_error("the txs belong to " + std::to_string(sets.size()) + " tx sets");
  return sets[0]->serialize();
}

// the lists of values that have no parent, under the name of what they list, as the bridge of monero-java writes them: {"accounts":[...]},
// {"subaddresses":[...]} and {"entries":[...]}
template <class T>
std::string json_of_named_list(const char* name, const std::vector<T>& items) {
  return std::string("{\"") + name + "\":" + json_of_list(items) + "}";
}

std::vector<std::shared_ptr<monero::monero_block>> blocks_of_outputs(const std::vector<std::shared_ptr<monero::monero_output_wallet>>& outputs) {
  std::vector<std::shared_ptr<monero::monero_tx_wallet>> txs;
  for (const std::shared_ptr<monero::monero_output_wallet>& output : outputs) {
    std::shared_ptr<monero::monero_tx_wallet> tx = std::static_pointer_cast<monero::monero_tx_wallet>(output->m_tx);
    if (tx == nullptr) throw std::runtime_error("output has no tx");
    if (std::find(txs.begin(), txs.end(), tx) == txs.end()) txs.push_back(tx);
  }
  return monero_utils::get_blocks_from_txs(txs);
}

// releases a tx query that nothing else holds. A query that has a transfer, an input or an output query points to each one, and each one
// points back, so the queries keep each other alive. monero_utils::free() resets the links of the transfer and the output query, and the
// input query is reset here
void release_tx_query(const std::shared_ptr<monero::monero_tx_query>& query) {
  if (query == nullptr) return;
  if (query->m_input_query != nullptr) query->m_input_query->m_tx_query.reset();
  monero_utils::free(query);
}

// reads the query of a tx from its JSON, as monero_tx_query::deserialize() does. When the JSON fails after a transfer, an input or an
// output query was read, monero-cpp leaves them pointing at the query that it drops, so none is ever freed. The query is made here, and it
// is released if its parser throws
std::shared_ptr<monero::monero_tx_query> parse_tx_query(const std::string& json) {
  boost::property_tree::ptree node;
  gen_utils::deserialize(json, node);
  std::shared_ptr<monero::monero_tx_query> query = std::make_shared<monero::monero_tx_query>();
  try {
    monero::monero_tx_query::from_property_tree(node, query);
  } catch (...) {
    release_tx_query(query);
    throw;
  }
  return query;
}

// the query as monero-java sends it, rooted at a block: {"txs":[the query of the tx]}, where the query of a transfer or of an output is the
// transferQuery or the outputQuery of the tx. A query of the flat forms of monero-c has no "txs", so a JSON that has it is rooted at a block.
// Gives the JSON of the query of the tx in it, or "{}" for a block with no txs, which matches everything. The block holds one tx query, as
// in monero-java, and the fields of the block itself are not read
bool tx_query_of_block(const rapidjson::Document& doc, std::string& tx_json) {
  auto it = doc.FindMember("txs");
  if (it == doc.MemberEnd()) return false;
  if (!it->value.IsArray()) throw std::invalid_argument("txs must be a JSON array");
  if (it->value.Size() > 1) throw std::invalid_argument("the query holds " + std::to_string(it->value.Size()) + " tx queries, and one can be used");
  if (it->value.Size() == 0) {
    tx_json = "{}";
    return true;
  }
  if (!it->value[0].IsObject()) throw std::invalid_argument("txs must hold a JSON object");
  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  it->value[0].Accept(writer);
  tx_json = buffer.GetString();
  return true;
}

// parses the query of the txs of get_txs(), flat or rooted at a block
std::shared_ptr<monero::monero_tx_query> tx_query_of(const char* json) {
  const char* p = json;
  while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
  if (*p != '{') throw std::invalid_argument("query must be a JSON object");
  std::string text(json);
  check_json_depth(text);
  rapidjson::Document doc;
  if (doc.Parse(text.c_str()).HasParseError() || !doc.IsObject()) throw std::invalid_argument("query must be a JSON object");
  std::string tx_json;
  if (tx_query_of_block(doc, tx_json)) text = tx_json;
  return parse_tx_query(text);
}

// the query of a transfer or of an output holds the query of its tx in "txQuery". monero-cpp reads the two as one tree that is rooted at
// a block, {"txs":[the query of the tx, with the query as its transferQuery or its outputQuery]}, and without it the query of the tx is
// lost, so the JSON of the tx is rebuilt that way. A query that is rooted at a block already, as monero-java sends it, has it
std::string tx_rooted_query(const char* json, const char* member) {
  std::string text(json);
  check_json_depth(text);
  rapidjson::Document doc;
  if (doc.Parse(text.c_str()).HasParseError() || !doc.IsObject()) throw std::invalid_argument("query must be a JSON object");
  std::string tx_json;
  if (tx_query_of_block(doc, tx_json)) return tx_json;
  rapidjson::Document::AllocatorType& allocator = doc.GetAllocator();
  rapidjson::Value tx_query(rapidjson::kObjectType);
  auto it = doc.FindMember("txQuery");
  if (it != doc.MemberEnd()) {
    if (!it->value.IsObject()) throw std::invalid_argument("txQuery must be a JSON object");
    tx_query = it->value;  // moves it
    doc.RemoveMember(it);
  }
  rapidjson::Value query;
  query.Swap(doc);
  tx_query.AddMember(rapidjson::StringRef(member), query, allocator);
  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  tx_query.Accept(writer);
  return buffer.GetString();
}

// reads the query of a tx that is in a block, as deserialize_from_block() of monero-cpp does
std::shared_ptr<monero::monero_tx_query> tx_query_in_block(const char* json, const char* member) {
  std::shared_ptr<monero::monero_tx_query> tx_query = parse_tx_query(tx_rooted_query(json, member));
  std::shared_ptr<monero::monero_block> block = std::make_shared<monero::monero_block>();
  block->m_txs.push_back(tx_query);
  tx_query->m_block = block;
  return tx_query;
}

// parses an optional query of transfers or of outputs. NULL gives the default query, which matches everything
std::shared_ptr<monero::monero_transfer_query> transfer_query_of(const char* json) {
  if (json == nullptr) return std::make_shared<monero::monero_transfer_query>();
  std::shared_ptr<monero::monero_tx_query> tx_query = tx_query_in_block(json, "transferQuery");
  std::shared_ptr<monero::monero_transfer_query> transfer_query = tx_query->m_transfer_query == nullptr ? std::make_shared<monero::monero_transfer_query>() : tx_query->m_transfer_query;
  transfer_query->m_tx_query = tx_query;
  // a flat query always has the transfer query in its tx query, and the search reads it from there. A block with no tx query or a tx query
  // with no transferQuery, which monero-java can send, has none, so it is linked here (release_tx_query() resets the link)
  if (tx_query->m_transfer_query == nullptr) tx_query->m_transfer_query = transfer_query;
  return transfer_query;
}

std::shared_ptr<monero::monero_output_query> output_query_of(const char* json) {
  if (json == nullptr) return std::make_shared<monero::monero_output_query>();
  std::shared_ptr<monero::monero_tx_query> tx_query = tx_query_in_block(json, "outputQuery");
  std::shared_ptr<monero::monero_output_query> input_query = tx_query->m_input_query == nullptr ? std::make_shared<monero::monero_output_query>() : tx_query->m_input_query;
  input_query->m_tx_query = tx_query;
  std::shared_ptr<monero::monero_output_query> output_query = tx_query->m_output_query == nullptr ? std::make_shared<monero::monero_output_query>() : tx_query->m_output_query;
  output_query->m_tx_query = tx_query;
  // the same for the output query, which the search reads from its tx query
  if (tx_query->m_output_query == nullptr) tx_query->m_output_query = output_query;
  return output_query;
}

// shares a wallet with a new handle, for a wallet that is also owned by another handle
::monero_wallet* wrap_shared(std::shared_ptr<monero::monero_wallet> wallet) {
  std::unique_ptr<::monero_wallet> handle(new ::monero_wallet());
  handle->wallet = std::move(wallet);
  return handle.release();
}

// the RPC methods are only on monero_wallet_rpc, so the handle must hold an RPC wallet
// the RPC client behind a wallet handle, or null for another kind of wallet
monero::monero_wallet_rpc* rpc_or_null(::monero_wallet* wallet) {
  return dynamic_cast<monero::monero_wallet_rpc*>(wallet->wallet.get());
}

monero::monero_wallet_rpc& as_rpc(::monero_wallet* wallet) {
  monero::monero_wallet_rpc* rpc = dynamic_cast<monero::monero_wallet_rpc*>(wallet->wallet.get());
  if (rpc == nullptr) throw std::invalid_argument("not an RPC wallet");
  return *rpc;
}

// the light wallet methods are only on monero_wallet_light, so the handle must hold a light wallet
monero::monero_wallet_light& as_light(::monero_wallet* wallet) {
  monero::monero_wallet_light* light = dynamic_cast<monero::monero_wallet_light*>(wallet->wallet.get());
  if (light == nullptr) throw std::invalid_argument("wallet is not a light wallet");
  return *light;
}

// parses the config of a light wallet, which a seed and keys can't both initialize, and which has
// no daemon: its server is the connection of the call, so a config that has one is a mistake. A
// light wallet has no files and no multisig, so a seed is always a mnemonic
std::shared_ptr<monero::monero_wallet_config> light_config_of(const char* json) {
  std::shared_ptr<monero::monero_wallet_config> config = wallet_config_of(json);
  if (config->m_server != nullptr) throw std::invalid_argument("Cannot provide server config for light wallet");
  bool has_seed = config->m_seed != boost::none && !config->m_seed->empty();
  bool has_keys = (config->m_primary_address != boost::none && !config->m_primary_address->empty()) || (config->m_private_view_key != boost::none && !config->m_private_view_key->empty()) ||
                  (config->m_private_spend_key != boost::none && !config->m_private_spend_key->empty());
  if (has_seed && has_keys) throw std::invalid_argument("Wallet may be initialized with a seed or keys but not both");
  if (has_seed) check_mnemonic_length(*config->m_seed);
  if (config->m_is_multisig != boost::none && *config->m_is_multisig) throw std::invalid_argument("A light wallet is not multisig");
  return config;
}

// a connection to a monero-wallet-rpc server, to open or create wallets on it
std::shared_ptr<monero::monero_wallet_rpc> rpc_client(const char* uri, const char* username, const char* password) {
  return std::make_shared<monero::monero_wallet_rpc>(std::string(uri), safe_str(username), safe_str(password));
}

// the config of a wallet that monero-wallet-rpc creates, with the name, the password and the language
std::shared_ptr<monero::monero_wallet_config> rpc_config(const char* name, const char* wallet_password, const char* language) {
  auto config = std::make_shared<monero::monero_wallet_config>();
  config->m_path = std::string(name);
  config->m_password = safe_str(wallet_password);
  if (language != nullptr && language[0] != '\0') config->m_language = std::string(language);
  return config;
}

// creates a wallet on a monero-wallet-rpc server and returns a handle to it
::monero_wallet* create_rpc_wallet(const char* uri, const char* username, const char* password, const std::shared_ptr<monero::monero_wallet_config>& config) {
  std::shared_ptr<monero::monero_wallet_rpc> rpc = rpc_client(uri, username, password);
  rpc->create_wallet(config);
  return wrap_shared(rpc);
}

} // namespace

struct monero_wallet_listener {
  std::shared_ptr<wallet_listener_core> core;
};

namespace {

// monero-cpp adds the listener for a sync and removes it after, so a listener that the handle
// already tracks uses the plain sync. Otherwise the removal would unregister it
monero::monero_sync_result sync_with_listener(::monero_wallet* wallet, ::monero_wallet_listener* listener, const uint64_t* start_height) {
  std::shared_ptr<monero::monero_wallet> previous;
  {
    std::lock_guard<std::mutex> lock(listener->core->registration_mutex);
    previous = listener->core->registered_with.lock();
  }
  if (previous && previous != wallet->wallet) throw std::runtime_error("listener is already registered with another wallet");
  if (previous) return start_height ? wallet->wallet->sync(*start_height) : wallet->wallet->sync();
  return start_height ? wallet->wallet->sync(*start_height, listener->core->adapter) : wallet->wallet->sync(listener->core->adapter);
}

} // namespace

extern "C" {

// -------------------------------- WALLET ------------------------------------

monero_result monero_wallet_create_random(const char* path, const char* password, int32_t network_type, const char* language, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(path, "path") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    // the files that wallet2 makes get no permission for the group and the others, whatever the umask of the process is. The chmod below is for
    // the files that were already there
    monero_c::private_file_creation private_files;
    monero::monero_wallet_config config = make_config(path, password, network_type, language);
    config_wipe wipe_config(config);
    std::unique_ptr<monero::monero_wallet_full> wallet(monero::monero_wallet_full::create_wallet(config));
    if (network_type == MONERO_UTILS_NETWORK_REGTEST) restart_from_genesis(*wallet, *config.m_password);
    make_wallet_files_private(wallet->get_path());
    *out_wallet = wrap(std::move(wallet), network_type);
  });
}

monero_result monero_wallet_create_from_seed(const char* path, const char* password, int32_t network_type, const char* seed, const char* seed_offset, uint64_t restore_height, const char* language, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(path, "path") || !require(seed, "seed") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    // the files that wallet2 makes get no permission for the group and the others, whatever the umask of the process is. The chmod below is for
    // the files that were already there
    monero_c::private_file_creation private_files;
    monero::monero_wallet_config config = make_config(path, password, network_type, language);
    config_wipe wipe_config(config);
    config.m_seed = mnemonic_of(seed);
    config.m_seed_offset = safe_str(seed_offset);
    config.m_restore_height = restore_height;
    std::unique_ptr<monero::monero_wallet_full> wallet(monero::monero_wallet_full::create_wallet(config));
    make_wallet_files_private(wallet->get_path());
    *out_wallet = wrap(std::move(wallet), network_type);
  });
}

monero_result monero_wallet_create_from_keys(const char* path, const char* password, int32_t network_type, const char* address, const char* private_view_key, const char* private_spend_key, uint64_t restore_height, const char* language, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(path, "path") || !require(address, "address") || !require(private_view_key, "private_view_key") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    // the files that wallet2 makes get no permission for the group and the others, whatever the umask of the process is. The chmod below is for
    // the files that were already there
    monero_c::private_file_creation private_files;
    monero::monero_wallet_config config = make_config(path, password, network_type, language);
    config_wipe wipe_config(config);
    config.m_primary_address = std::string(address);
    config.m_private_view_key = std::string(private_view_key);
    config.m_private_spend_key = safe_str(private_spend_key);
    config.m_restore_height = restore_height;
    std::unique_ptr<monero::monero_wallet_full> wallet(monero::monero_wallet_full::create_wallet(config));
    make_wallet_files_private(wallet->get_path());
    *out_wallet = wrap(std::move(wallet), network_type);
  });
}

monero_result monero_wallet_create(const char* config_json, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(config_json, "config_json") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    // the files that wallet2 makes get no permission for the group and the others, whatever the umask of the process is. The chmod below is for
    // the files that were already there
    monero_c::private_file_creation private_files;
    std::shared_ptr<monero::monero_wallet_config> config = wallet_config_of(config_json);
    config_wipe wipe_config(*config);
    bool has_seed = config->m_seed != boost::none && !config->m_seed->empty();
    bool has_keys = (config->m_primary_address != boost::none && !config->m_primary_address->empty()) || (config->m_private_view_key != boost::none && !config->m_private_view_key->empty()) ||
                    (config->m_private_spend_key != boost::none && !config->m_private_spend_key->empty());
    if (has_seed && has_keys) throw std::invalid_argument("Wallet may be initialized with a seed or keys but not both");
    // the seed of a multisig wallet is hex data, which can be longer than any mnemonic
    if (has_seed && !(config->m_is_multisig != boost::none && *config->m_is_multisig)) check_mnemonic_length(*config->m_seed);
    bool regtest = config->m_regtest != boost::none && *config->m_regtest;
    std::unique_ptr<monero::monero_wallet_full> wallet(monero::monero_wallet_full::create_wallet(*config));
    if (regtest && !has_seed && !has_keys) restart_from_genesis(*wallet, config->m_password != boost::none ? *config->m_password : std::string());
    make_wallet_files_private(wallet->get_path());
    *out_wallet = wrap(std::move(wallet), regtest ? MONERO_UTILS_NETWORK_REGTEST : static_cast<int32_t>(*config->m_network_type));
  });
}

monero_result monero_wallet_open(const char* path, const char* password, int32_t network_type, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(path, "path") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    monero_c::secret_string wallet_password(password);
    *out_wallet = wrap(std::unique_ptr<monero::monero_wallet_full>(monero::monero_wallet_full::open_wallet(std::string(path), wallet_password.get(), network_of<monero::monero_network_type>(network_type), network_type == MONERO_UTILS_NETWORK_REGTEST)), network_type);
    // only a wallet that opened, so a wrong password changes nothing
    tighten_wallet_files(std::string(path));
  });
}

monero_result monero_wallet_open_data(const char* password, int32_t network_type, const uint8_t* keys_data, size_t keys_len, const uint8_t* cache_data, size_t cache_len, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(keys_data, "keys_data") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    if (keys_len == 0) throw std::invalid_argument("keys_len must not be 0");
    if (cache_data == nullptr && cache_len != 0) throw std::invalid_argument("cache_data must not be null when cache_len is not 0");
    monero_c::secret_string wallet_password(password);
    std::string keys(reinterpret_cast<const char*>(keys_data), keys_len);
    std::string cache = cache_data == nullptr ? std::string() : std::string(reinterpret_cast<const char*>(cache_data), cache_len);
    *out_wallet = wrap(std::unique_ptr<monero::monero_wallet_full>(monero::monero_wallet_full::open_wallet_data(wallet_password.get(), network_of<monero::monero_network_type>(network_type), keys, cache, std::make_shared<monero::monero_rpc_connection>(), nullptr, network_type == MONERO_UTILS_NETWORK_REGTEST)), network_type);
  });
}

monero_result monero_wallet_exists(const char* path, bool* out_exists) {
  if (!require(path, "path") || !require(out_exists, "out_exists")) return MONERO_ERROR;
  return guard([&] { *out_exists = monero::monero_wallet_full::wallet_exists(std::string(path)); });
}

monero_result monero_wallet_get_seed_languages(char** out_json) {
  reset_out(out_json);
  if (!require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(json_of_strings(monero::monero_wallet_full::get_seed_languages())); });
}

monero_result monero_wallet_keys_create_random(int32_t network_type, const char* language, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    monero::monero_wallet_config config = make_config(nullptr, nullptr, network_type, language);
    config_wipe wipe_config(config);
    *out_wallet = wrap(std::unique_ptr<monero::monero_wallet>(monero::monero_wallet_keys::create_wallet_random(config)), network_type);
  });
}

monero_result monero_wallet_keys_create_from_seed(int32_t network_type, const char* seed, const char* seed_offset, const char* language, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(seed, "seed") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    monero::monero_wallet_config config = make_config(nullptr, nullptr, network_type, language);
    config_wipe wipe_config(config);
    config.m_seed = mnemonic_of(seed);
    config.m_seed_offset = safe_str(seed_offset);
    *out_wallet = wrap(std::unique_ptr<monero::monero_wallet>(monero::monero_wallet_keys::create_wallet_from_seed(config)), network_type);
  });
}

monero_result monero_wallet_keys_create_from_keys(int32_t network_type, const char* address, const char* private_view_key, const char* private_spend_key, const char* language, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(address, "address") || !require(private_view_key, "private_view_key") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    monero::monero_wallet_config config = make_config(nullptr, nullptr, network_type, language);
    config_wipe wipe_config(config);
    config.m_primary_address = std::string(address);
    config.m_private_view_key = std::string(private_view_key);
    config.m_private_spend_key = safe_str(private_spend_key);
    *out_wallet = wrap(std::unique_ptr<monero::monero_wallet>(monero::monero_wallet_keys::create_wallet_from_keys(config)), network_type);
  });
}

monero_result monero_wallet_save(::monero_wallet* wallet) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    // the files that wallet2 makes get no permission for the group and the others, whatever the umask of the process is. The chmod below is for
    // the files that were already there
    monero_c::private_file_creation private_files;
    wallet->wallet->save();
    make_wallet_files_private(*wallet->wallet);
  });
}

// the keys and the cache are only in the full wallet, which is the one that has files
static monero::monero_wallet_full& full_wallet_of(::monero_wallet* wallet, const char* what) {
  monero::monero_wallet_full* full = dynamic_cast<monero::monero_wallet_full*>(wallet->wallet.get());
  if (full == nullptr) throw std::runtime_error(std::string(what) + " not supported");
  return *full;
}

monero_result monero_wallet_get_keys_file_buffer(::monero_wallet* wallet, const char* password, bool view_only, uint8_t** out_data, size_t* out_len) {
  reset_out(out_data);
  reset_out(out_len);
  if (!require(wallet, "wallet") || !require(out_data, "out_data") || !require(out_len, "out_len")) return MONERO_ERROR;
  return guard([&] {
    monero_c::secret_string wallet_password(password);
    std::string buffer = full_wallet_of(wallet, "get_keys_file_buffer()").get_keys_file_buffer(epee::wipeable_string(wallet_password.get()), view_only);
    *out_data = dup_buffer(buffer, out_len);
  });
}

monero_result monero_wallet_get_cache_file_buffer(::monero_wallet* wallet, uint8_t** out_data, size_t* out_len) {
  reset_out(out_data);
  reset_out(out_len);
  if (!require(wallet, "wallet") || !require(out_data, "out_data") || !require(out_len, "out_len")) return MONERO_ERROR;
  return guard([&] {
    std::string buffer = full_wallet_of(wallet, "get_cache_file_buffer()").get_cache_file_buffer();
    *out_data = dup_buffer(buffer, out_len);
  });
}

monero_result monero_wallet_close(::monero_wallet* wallet, bool save) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    // the callbacks of the sync that the close drains are done when the call returns
    std::string path;
    if (save) {
      monero::monero_wallet_full* full_wallet = dynamic_cast<monero::monero_wallet_full*>(wallet->wallet.get());
      if (full_wallet != nullptr && !full_wallet->is_closed()) path = full_wallet->get_path();
    }
    callbacks_flush flush(*wallet->wallet, nullptr);
    {
      // only a close that saves makes files
      monero_c::private_file_creation private_files(save);
      wallet->wallet->close(save);
    }
    if (save) make_wallet_files_private(path);
  });
}

monero_result monero_wallet_request_shutdown(::monero_wallet* wallet) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    // only the full wallet has a sync and requests to abort. It is the one call that runs while another thread is inside the wallet
    monero::monero_wallet_full* full = dynamic_cast<monero::monero_wallet_full*>(wallet->wallet.get());
    if (full == nullptr) throw std::runtime_error("request_shutdown() not supported");
    full->request_shutdown();
  });
}

void monero_wallet_free(::monero_wallet* wallet) {
  delete wallet;
}

monero_result monero_wallet_get_network_type(::monero_wallet* wallet, monero_utils_network_type* out_network_type) {
  if (!require(wallet, "wallet") || !require(out_network_type, "out_network_type")) return MONERO_ERROR;
  return guard([&] {
    // monero-cpp runs regtest as mainnet with a flag, so the handle tells regtest apart
    *out_network_type = wallet->regtest ? MONERO_UTILS_NETWORK_REGTEST : static_cast<monero_utils_network_type>(wallet->wallet->get_network_type());
  });
}

monero_result monero_wallet_is_view_only(::monero_wallet* wallet, bool* out_view_only) {
  if (!require(wallet, "wallet") || !require(out_view_only, "out_view_only")) return MONERO_ERROR;
  return guard([&] { *out_view_only = wallet->wallet->is_view_only(); });
}

monero_result monero_wallet_is_multisig(::monero_wallet* wallet, bool* out_multisig) {
  if (!require(wallet, "wallet") || !require(out_multisig, "out_multisig")) return MONERO_ERROR;
  return guard([&] { *out_multisig = wallet->wallet->is_multisig(); });
}

monero_result monero_wallet_get_seed(::monero_wallet* wallet, char** out_seed) {
  reset_out(out_seed);
  if (!require(wallet, "wallet") || !require(out_seed, "out_seed")) return MONERO_ERROR;
  return guard([&] { *out_seed = dup_secret(wallet->wallet->get_seed()); });
}

monero_result monero_wallet_get_seed_language(::monero_wallet* wallet, char** out_language) {
  reset_out(out_language);
  if (!require(wallet, "wallet") || !require(out_language, "out_language")) return MONERO_ERROR;
  return guard([&] { *out_language = dup_string(wallet->wallet->get_seed_language()); });
}

monero_result monero_wallet_get_primary_address(::monero_wallet* wallet, char** out_address) {
  reset_out(out_address);
  if (!require(wallet, "wallet") || !require(out_address, "out_address")) return MONERO_ERROR;
  return guard([&] { *out_address = dup_string(wallet->wallet->get_primary_address()); });
}

monero_result monero_wallet_get_private_view_key(::monero_wallet* wallet, char** out_key) {
  reset_out(out_key);
  if (!require(wallet, "wallet") || !require(out_key, "out_key")) return MONERO_ERROR;
  return guard([&] { *out_key = dup_secret(wallet->wallet->get_private_view_key()); });
}

monero_result monero_wallet_get_private_spend_key(::monero_wallet* wallet, char** out_key) {
  reset_out(out_key);
  if (!require(wallet, "wallet") || !require(out_key, "out_key")) return MONERO_ERROR;
  return guard([&] { *out_key = dup_secret(wallet->wallet->get_private_spend_key()); });
}

monero_result monero_wallet_get_height(::monero_wallet* wallet, uint64_t* out_height) {
  if (!require(wallet, "wallet") || !require(out_height, "out_height")) return MONERO_ERROR;
  return guard([&] { *out_height = wallet->wallet->get_height(); });
}

monero_result monero_wallet_get_balance(::monero_wallet* wallet, uint64_t* out_balance) {
  if (!require(wallet, "wallet") || !require(out_balance, "out_balance")) return MONERO_ERROR;
  return guard([&] { *out_balance = wallet->wallet->get_balance(); });
}

monero_result monero_wallet_get_unlocked_balance(::monero_wallet* wallet, uint64_t* out_balance) {
  if (!require(wallet, "wallet") || !require(out_balance, "out_balance")) return MONERO_ERROR;
  return guard([&] { *out_balance = wallet->wallet->get_unlocked_balance(); });
}

monero_result monero_wallet_get_account_balance(::monero_wallet* wallet, uint32_t account_idx, uint64_t* out_balance) {
  if (!require(wallet, "wallet") || !require(out_balance, "out_balance")) return MONERO_ERROR;
  return guard([&] { *out_balance = wallet->wallet->get_balance(account_idx); });
}

monero_result monero_wallet_get_subaddress_balance(::monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, uint64_t* out_balance) {
  if (!require(wallet, "wallet") || !require(out_balance, "out_balance")) return MONERO_ERROR;
  return guard([&] { *out_balance = wallet->wallet->get_balance(account_idx, subaddress_idx); });
}

monero_result monero_wallet_get_account_unlocked_balance(::monero_wallet* wallet, uint32_t account_idx, uint64_t* out_balance) {
  if (!require(wallet, "wallet") || !require(out_balance, "out_balance")) return MONERO_ERROR;
  return guard([&] { *out_balance = wallet->wallet->get_unlocked_balance(account_idx); });
}

monero_result monero_wallet_get_subaddress_unlocked_balance(::monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, uint64_t* out_balance) {
  if (!require(wallet, "wallet") || !require(out_balance, "out_balance")) return MONERO_ERROR;
  return guard([&] { *out_balance = wallet->wallet->get_unlocked_balance(account_idx, subaddress_idx); });
}

monero_result monero_wallet_get_address(::monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, char** out_address) {
  reset_out(out_address);
  if (!require(wallet, "wallet") || !require(out_address, "out_address")) return MONERO_ERROR;
  return guard([&] { *out_address = dup_string(wallet->wallet->get_address(account_idx, subaddress_idx)); });
}

monero_result monero_wallet_get_integrated_address(::monero_wallet* wallet, const char* standard_address, const char* payment_id, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->get_integrated_address(safe_str(standard_address), safe_str(payment_id)).serialize()); });
}

monero_result monero_wallet_decode_integrated_address(::monero_wallet* wallet, const char* integrated_address, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(integrated_address, "integrated_address") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->decode_integrated_address(std::string(integrated_address)).serialize()); });
}

monero_result monero_wallet_get_account(::monero_wallet* wallet, uint32_t account_idx, bool include_subaddresses, bool skip_balances, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    // only a wallet of a server can skip the balances of the subaddresses, which cost it a request
    monero::monero_wallet_rpc* rpc = rpc_or_null(wallet);
    monero::monero_account account = rpc != nullptr ? rpc->get_account(account_idx, include_subaddresses, skip_balances) : wallet->wallet->get_account(account_idx, include_subaddresses);
    *out_json = dup_string(account.serialize());
  });
}

monero_result monero_wallet_get_subaddresses(::monero_wallet* wallet, uint32_t account_idx, const uint32_t* subaddress_indices, size_t num_subaddress_indices, bool skip_balances, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    auto indices = array_of(subaddress_indices, num_subaddress_indices, "subaddress_indices");
    monero::monero_wallet_rpc* rpc = rpc_or_null(wallet);
    std::vector<monero::monero_subaddress> subaddresses = rpc != nullptr ? rpc->get_subaddresses(account_idx, indices, skip_balances) : wallet->wallet->get_subaddresses(account_idx, indices);
    *out_json = dup_string(json_of_named_list("subaddresses", subaddresses));
  });
}

monero_result monero_wallet_sign_message(::monero_wallet* wallet, const char* message, int32_t signature_type, uint32_t account_idx, uint32_t subaddress_idx, char** out_signature) {
  reset_out(out_signature);
  if (!require(wallet, "wallet") || !require(message, "message") || !require(out_signature, "out_signature")) return MONERO_ERROR;
  return guard([&] { *out_signature = dup_string(wallet->wallet->sign_message(std::string(message), to_signature_type(signature_type), account_idx, subaddress_idx)); });
}

monero_result monero_wallet_verify_message(::monero_wallet* wallet, const char* message, const char* address, const char* signature, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(message, "message") || !require(address, "address") || !require(signature, "signature") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->verify_message(std::string(message), std::string(address), std::string(signature)).serialize()); });
}

monero_result monero_wallet_add_address_book_entry(::monero_wallet* wallet, const char* address, const char* description, uint64_t* out_index) {
  if (!require(wallet, "wallet") || !require(address, "address") || !require(out_index, "out_index")) return MONERO_ERROR;
  return guard([&] { *out_index = wallet->wallet->add_address_book_entry(std::string(address), safe_str(description)); });
}

monero_result monero_wallet_edit_address_book_entry(::monero_wallet* wallet, uint64_t index, const char* address, const char* description) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->edit_address_book_entry(index, address != nullptr, safe_str(address), description != nullptr, safe_str(description)); });
}

monero_result monero_wallet_delete_address_book_entry(::monero_wallet* wallet, uint64_t index) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->delete_address_book_entry(index); });
}

monero_result monero_wallet_get_address_book_entries(::monero_wallet* wallet, const uint64_t* indices, size_t num_indices, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(json_of_named_list("entries", wallet->wallet->get_address_book_entries(array_of(indices, num_indices, "indices")))); });
}

monero_result monero_wallet_change_password(::monero_wallet* wallet, const char* old_password, const char* new_password) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    // the files that wallet2 makes get no permission for the group and the others, whatever the umask of the process is. The chmod below is for
    // the files that were already there
    monero_c::private_file_creation private_files;
    monero_c::secret_string old_secret(old_password);
    monero_c::secret_string new_secret(new_password);
    wallet->wallet->change_password(old_secret.get(), new_secret.get());
    make_wallet_files_private(*wallet->wallet);
  });
}

monero_result monero_wallet_create_account(::monero_wallet* wallet, const char* label, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->create_account(safe_str(label)).serialize()); });
}

monero_result monero_wallet_create_subaddress(::monero_wallet* wallet, uint32_t account_idx, const char* label, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->create_subaddress(account_idx, safe_str(label)).serialize()); });
}

monero_result monero_wallet_get_accounts(::monero_wallet* wallet, bool include_subaddresses, const char* tag, bool skip_balances, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    monero::monero_wallet_rpc* rpc = rpc_or_null(wallet);
    std::vector<monero::monero_account> accounts = rpc != nullptr ? rpc->get_accounts(include_subaddresses, safe_str(tag), skip_balances) : wallet->wallet->get_accounts(include_subaddresses, safe_str(tag));
    *out_json = dup_string(json_of_named_list("accounts", accounts));
  });
}

monero_result monero_wallet_get_address_index(::monero_wallet* wallet, const char* address, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(address, "address") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->get_address_index(std::string(address)).serialize()); });
}

monero_result monero_wallet_get_subaddress(::monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->get_subaddress(account_idx, subaddress_idx).serialize()); });
}

monero_result monero_wallet_set_account_label(::monero_wallet* wallet, uint32_t account_idx, const char* label) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  // the label of an account is the one of its primary address
  return guard([&] { wallet->wallet->set_subaddress_label(account_idx, 0, safe_str(label)); });
}

monero_result monero_wallet_set_subaddress_label(::monero_wallet* wallet, uint32_t account_idx, uint32_t subaddress_idx, const char* label) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->set_subaddress_label(account_idx, subaddress_idx, safe_str(label)); });
}

monero_result monero_wallet_set_account_tag_label(::monero_wallet* wallet, const char* tag, const char* label) {
  if (!require(wallet, "wallet") || !require(tag, "tag")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->set_account_tag_label(std::string(tag), safe_str(label)); });
}

monero_result monero_wallet_get_account_tags(::monero_wallet* wallet, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(json_of_list(wallet->wallet->get_account_tags())); });
}

monero_result monero_wallet_tag_accounts(::monero_wallet* wallet, const char* tag, const uint32_t* account_indices, size_t num_account_indices) {
  if (!require(wallet, "wallet") || !require(tag, "tag")) return MONERO_ERROR;
  return guard([&] {
    auto accounts = array_of(account_indices, num_account_indices, "account_indices");
    wallet->wallet->tag_accounts(std::string(tag), accounts);
  });
}

monero_result monero_wallet_untag_accounts(::monero_wallet* wallet, const uint32_t* account_indices, size_t num_account_indices) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    auto accounts = array_of(account_indices, num_account_indices, "account_indices");
    wallet->wallet->untag_accounts(accounts);
  });
}

monero_result monero_wallet_get_attribute(::monero_wallet* wallet, const char* key, bool* out_found, char** out_value) {
  reset_out(out_value);
  if (!require(wallet, "wallet") || !require(key, "key") || !require(out_found, "out_found") || !require(out_value, "out_value")) return MONERO_ERROR;
  return guard([&] {
    std::string value;
    *out_found = wallet->wallet->get_attribute(std::string(key), value);
    if (*out_found) *out_value = dup_string(value);
  });
}

monero_result monero_wallet_set_attribute(::monero_wallet* wallet, const char* key, const char* value) {
  if (!require(wallet, "wallet") || !require(key, "key")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->set_attribute(std::string(key), safe_str(value)); });
}

monero_result monero_wallet_get_default_fee_priority(::monero_wallet* wallet, ::monero_tx_priority* out_priority) {
  if (!require(wallet, "wallet") || !require(out_priority, "out_priority")) return MONERO_ERROR;
  return guard([&] { *out_priority = static_cast<::monero_tx_priority>(wallet->wallet->get_default_fee_priority()); });
}

monero_result monero_wallet_get_path(::monero_wallet* wallet, char** out_path) {
  reset_out(out_path);
  if (!require(wallet, "wallet") || !require(out_path, "out_path")) return MONERO_ERROR;
  return guard([&] { *out_path = dup_string(wallet->wallet->get_path()); });
}

monero_result monero_wallet_get_public_view_key(::monero_wallet* wallet, char** out_key) {
  reset_out(out_key);
  if (!require(wallet, "wallet") || !require(out_key, "out_key")) return MONERO_ERROR;
  return guard([&] { *out_key = dup_string(wallet->wallet->get_public_view_key()); });
}

monero_result monero_wallet_get_public_spend_key(::monero_wallet* wallet, char** out_key) {
  reset_out(out_key);
  if (!require(wallet, "wallet") || !require(out_key, "out_key")) return MONERO_ERROR;
  return guard([&] { *out_key = dup_string(wallet->wallet->get_public_spend_key()); });
}

monero_result monero_wallet_get_version(::monero_wallet* wallet, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->get_version().serialize()); });
}

monero_result monero_wallet_get_restore_height(::monero_wallet* wallet, uint64_t* out_height) {
  if (!require(wallet, "wallet") || !require(out_height, "out_height")) return MONERO_ERROR;
  return guard([&] { *out_height = wallet->wallet->get_restore_height(); });
}

monero_result monero_wallet_set_restore_height(::monero_wallet* wallet, uint64_t restore_height) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->set_restore_height(restore_height); });
}

monero_result monero_wallet_is_closed(::monero_wallet* wallet, bool* out_closed) {
  if (!require(wallet, "wallet") || !require(out_closed, "out_closed")) return MONERO_ERROR;
  return guard([&] { *out_closed = wallet->wallet->is_closed(); });
}

monero_result monero_wallet_export_key_images(::monero_wallet* wallet, bool all, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->export_key_images(all)->serialize()); });
}

monero_result monero_wallet_get_new_key_images_from_last_import(::monero_wallet* wallet, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  // the key images that the wallet hasn't exported yet are the ones of the outputs that it imported last, as monero-java does it
  return guard([&] { *out_json = dup_string(json_of_list(wallet->wallet->export_key_images(false)->m_key_images)); });
}

monero_result monero_wallet_import_key_images(::monero_wallet* wallet, const char* key_images_json, uint64_t offset, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(key_images_json, "key_images_json") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->import_key_images(parse_key_images(key_images_json), offset)->serialize()); });
}

monero_result monero_wallet_export_outputs(::monero_wallet* wallet, bool all, char** out_hex) {
  reset_out(out_hex);
  if (!require(wallet, "wallet") || !require(out_hex, "out_hex")) return MONERO_ERROR;
  return guard([&] { *out_hex = dup_string(wallet->wallet->export_outputs(all)); });
}

monero_result monero_wallet_import_outputs(::monero_wallet* wallet, const char* outputs_hex, int32_t* out_num_imported) {
  if (!require(wallet, "wallet") || !require(outputs_hex, "outputs_hex") || !require(out_num_imported, "out_num_imported")) return MONERO_ERROR;
  return guard([&] { *out_num_imported = wallet->wallet->import_outputs(std::string(outputs_hex)); });
}

monero_result monero_wallet_freeze_output(::monero_wallet* wallet, const char* key_image) {
  if (!require(wallet, "wallet") || !require(key_image, "key_image")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->freeze_output(std::string(key_image)); });
}

monero_result monero_wallet_thaw_output(::monero_wallet* wallet, const char* key_image) {
  if (!require(wallet, "wallet") || !require(key_image, "key_image")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->thaw_output(std::string(key_image)); });
}

monero_result monero_wallet_is_output_frozen(::monero_wallet* wallet, const char* key_image, bool* out_frozen) {
  if (!require(wallet, "wallet") || !require(key_image, "key_image") || !require(out_frozen, "out_frozen")) return MONERO_ERROR;
  return guard([&] { *out_frozen = wallet->wallet->is_output_frozen(std::string(key_image)); });
}

monero_result monero_wallet_get_tx_note(::monero_wallet* wallet, const char* tx_hash, char** out_note) {
  reset_out(out_note);
  if (!require(wallet, "wallet") || !require(tx_hash, "tx_hash") || !require(out_note, "out_note")) return MONERO_ERROR;
  return guard([&] { *out_note = dup_string(wallet->wallet->get_tx_note(std::string(tx_hash))); });
}

monero_result monero_wallet_set_tx_note(::monero_wallet* wallet, const char* tx_hash, const char* note) {
  if (!require(wallet, "wallet") || !require(tx_hash, "tx_hash")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->set_tx_note(std::string(tx_hash), safe_str(note)); });
}

monero_result monero_wallet_get_tx_notes(::monero_wallet* wallet, const char* const* tx_hashes, size_t num_tx_hashes, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(json_of_strings(wallet->wallet->get_tx_notes(string_array(tx_hashes, num_tx_hashes, "tx_hashes")))); });
}

monero_result monero_wallet_set_tx_notes(::monero_wallet* wallet, const char* const* tx_hashes, const char* const* notes, size_t num_tx_hashes) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->set_tx_notes(string_array(tx_hashes, num_tx_hashes, "tx_hashes"), string_array(notes, num_tx_hashes, "notes")); });
}

monero_result monero_wallet_set_daemon_connection(::monero_wallet* wallet, const char* uri, const char* username, const char* password, const char* proxy_uri, const bool* is_trusted, bool ssl_verify) {
  if (!require(wallet, "wallet") || !require(uri, "uri")) return MONERO_ERROR;
  return guard([&] {
    // the connection object carries ssl_verify, the uri overload of monero-cpp doesn't take it
    std::shared_ptr<monero::monero_rpc_connection> connection = std::make_shared<monero::monero_rpc_connection>(std::string(uri), safe_str(username), safe_str(password), safe_str(proxy_uri));
    connection->m_ssl_verify = ssl_verify;
    wallet->wallet->set_daemon_connection(connection, optional_of(is_trusted));
  });
}

monero_result monero_wallet_get_daemon_connection(::monero_wallet* wallet, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    std::shared_ptr<monero::monero_rpc_connection> connection = wallet->wallet->get_daemon_connection();
    if (connection) *out_json = dup_string(connection->serialize());
  });
}

monero_result monero_wallet_is_daemon_trusted(::monero_wallet* wallet, bool* out_trusted) {
  if (!require(wallet, "wallet") || !require(out_trusted, "out_trusted")) return MONERO_ERROR;
  return guard([&] { *out_trusted = wallet->wallet->is_daemon_trusted(); });
}

// -------------------------------- LISTENERS ---------------------------------

monero_result monero_wallet_listener_create(const monero_wallet_listener_callbacks* callbacks, ::monero_wallet_listener** out_listener) {
  reset_out(out_listener);
  if (!require(callbacks, "callbacks") || !require(out_listener, "out_listener")) return MONERO_ERROR;
  return guard([&] {
    std::unique_ptr<::monero_wallet_listener> listener(new ::monero_wallet_listener());
    listener->core = std::make_shared<wallet_listener_core>();
    listener->core->adapter.callbacks = monero_c::copy_callbacks(*callbacks, offsetof(monero_wallet_listener_callbacks, user_data) + sizeof(void*));
    {
      std::lock_guard<std::mutex> lock(live_listeners_mutex());
      live_listeners()[&listener->core->adapter] = listener->core;
      listener->core->handle = listener.get();
    }
    *out_listener = listener.release();
  });
}

void monero_wallet_listener_free(::monero_wallet_listener* listener) {
  if (listener == nullptr) return;
  std::shared_ptr<monero::monero_wallet> wallet;
  {
    std::lock_guard<std::mutex> lock(listener->core->registration_mutex);
    wallet = listener->core->registered_with.lock();
  }
  if (wallet) {
    try {
      wallet->remove_listener(listener->core->adapter);
    } catch (...) {
      // release the listener even if the removal fails
    }
  }
  // from here a call on another thread that lists the listeners of a wallet doesn't find it, and the one that has found it keeps it alive
  {
    std::lock_guard<std::mutex> lock(live_listeners_mutex());
    live_listeners().erase(&listener->core->adapter);
    listener->core->handle = nullptr;
  }
  delete listener;
}

monero_result monero_wallet_add_listener(::monero_wallet* wallet, ::monero_wallet_listener* listener) {
  if (!require(wallet, "wallet") || !require(listener, "listener")) return MONERO_ERROR;
  return guard([&] {
    // reserve the wallet under the lock, so one listener can't join two wallets
    std::shared_ptr<monero::monero_wallet> previous;
    {
      std::lock_guard<std::mutex> lock(listener->core->registration_mutex);
      previous = listener->core->registered_with.lock();
      if (previous && previous != wallet->wallet) throw std::runtime_error("listener is already registered with another wallet");
      listener->core->registered_with = wallet->wallet;
    }
    try {
      wallet->wallet->add_listener(listener->core->adapter);
    } catch (...) {
      if (!previous) {
        std::lock_guard<std::mutex> lock(listener->core->registration_mutex);
        if (listener->core->registered_with.lock() == wallet->wallet) listener->core->registered_with.reset();
      }
      throw;
    }
  });
}

monero_result monero_wallet_remove_listener(::monero_wallet* wallet, ::monero_wallet_listener* listener) {
  if (!require(wallet, "wallet") || !require(listener, "listener")) return MONERO_ERROR;
  return guard([&] {
    // monero-cpp notifies under its own lock, so this runs without registration_mutex
    wallet->wallet->remove_listener(listener->core->adapter);
    // no callback of the listener comes after the removal: the events that wait are dropped, and the one that runs is waited for. A callback
    // that removes its own listener only drops them
    listener->core->adapter.queue->cancel();
    std::lock_guard<std::mutex> lock(listener->core->registration_mutex);
    if (listener->core->registered_with.lock() == wallet->wallet) listener->core->registered_with.reset();
  });
}

monero_result monero_wallet_remove_listeners(::monero_wallet* wallet) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    for (monero::monero_wallet_listener* listener : wallet->wallet->get_listeners()) {
      // the cores are looked up before anything else, since a listener that is freed meanwhile is gone from monero-cpp but not from the copy
      std::shared_ptr<wallet_listener_core> core = core_of(listener);
      wallet->wallet->remove_listener(core != nullptr ? static_cast<monero::monero_wallet_listener&>(core->adapter) : *listener);
      // listeners that don't come from the C ABI have no handle to reset
      if (core == nullptr) continue;
      core->adapter.queue->cancel();
      std::lock_guard<std::mutex> lock(core->registration_mutex);
      if (core->registered_with.lock() == wallet->wallet) core->registered_with.reset();
    }
  });
}

monero_result monero_wallet_get_listeners(::monero_wallet* wallet, ::monero_wallet_listener*** out_listeners, size_t* out_count) {
  reset_out(out_listeners);
  reset_out(out_count);
  if (!require(wallet, "wallet") || !require(out_listeners, "out_listeners") || !require(out_count, "out_count")) return MONERO_ERROR;
  return guard([&] {
    std::vector<::monero_wallet_listener*> handles;
    for (monero::monero_wallet_listener* listener : wallet->wallet->get_listeners()) {
      // a listener that doesn't come from the C ABI has no handle to give, and neither has one whose handle was freed
      ::monero_wallet_listener* handle = handle_of(listener);
      if (handle != nullptr) handles.push_back(handle);
    }
    *out_listeners = dup_array(handles, out_count);
  });
}

// -------------------------------- DAEMON ------------------------------------

monero_result monero_wallet_sync(::monero_wallet* wallet, const uint64_t* start_height, ::monero_wallet_listener* listener, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    // the callbacks of the sync are done when the call returns, the failure of the sync included
    callbacks_flush flush(*wallet->wallet, listener != nullptr ? listener->core->adapter.queue : nullptr);
    monero::monero_sync_result result = listener ? sync_with_listener(wallet, listener, start_height) : (start_height ? wallet->wallet->sync(*start_height) : wallet->wallet->sync());
    *out_json = dup_string(result.serialize());
  });
}

monero_result monero_wallet_start_syncing(::monero_wallet* wallet, uint64_t sync_period_ms) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    check_period_ms(sync_period_ms);
    wallet->wallet->start_syncing(sync_period_ms);
  });
}

monero_result monero_wallet_stop_syncing(::monero_wallet* wallet) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->stop_syncing(); });
}

monero_result monero_wallet_is_connected_to_daemon(::monero_wallet* wallet, bool* out_connected) {
  if (!require(wallet, "wallet") || !require(out_connected, "out_connected")) return MONERO_ERROR;
  return guard([&] { *out_connected = wallet->wallet->is_connected_to_daemon(); });
}

monero_result monero_wallet_is_daemon_synced(::monero_wallet* wallet, bool* out_synced) {
  if (!require(wallet, "wallet") || !require(out_synced, "out_synced")) return MONERO_ERROR;
  return guard([&] { *out_synced = wallet->wallet->is_daemon_synced(); });
}

monero_result monero_wallet_is_synced(::monero_wallet* wallet, bool* out_synced) {
  if (!require(wallet, "wallet") || !require(out_synced, "out_synced")) return MONERO_ERROR;
  return guard([&] { *out_synced = wallet->wallet->is_synced(); });
}

monero_result monero_wallet_get_daemon_height(::monero_wallet* wallet, uint64_t* out_height) {
  if (!require(wallet, "wallet") || !require(out_height, "out_height")) return MONERO_ERROR;
  return guard([&] { *out_height = wallet->wallet->get_daemon_height(); });
}

monero_result monero_wallet_get_daemon_max_peer_height(::monero_wallet* wallet, uint64_t* out_height) {
  if (!require(wallet, "wallet") || !require(out_height, "out_height")) return MONERO_ERROR;
  return guard([&] { *out_height = wallet->wallet->get_daemon_max_peer_height(); });
}

monero_result monero_wallet_wait_for_next_block(::monero_wallet* wallet, uint64_t* out_height) {
  if (!require(wallet, "wallet") || !require(out_height, "out_height")) return MONERO_ERROR;
  return guard([&] { *out_height = wallet->wallet->wait_for_next_block(); });
}

monero_result monero_wallet_wait_for_next_block_timeout(::monero_wallet* wallet, uint32_t timeout_ms, uint64_t* out_height, bool* out_timed_out) {
  if (!require(wallet, "wallet") || !require(out_height, "out_height") || !require(out_timed_out, "out_timed_out")) return MONERO_ERROR;
  return guard([&] {
    check_timeout_ms(timeout_ms);
    next_block_waiter waiter;
    wallet->wallet->add_listener(waiter);
    wallet_listener_removal removal{*wallet->wallet, waiter};
    uint64_t height = 0;
    bool arrived = waiter.wait(std::chrono::milliseconds(timeout_ms), height);
    *out_height = height;
    *out_timed_out = !arrived;
  });
}

monero_result monero_wallet_scan_txs(::monero_wallet* wallet, const char* const* tx_hashes, size_t num_tx_hashes) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    // the callbacks of the scan are done when the call returns, the failure of the scan included
    callbacks_flush flush(*wallet->wallet, nullptr);
    wallet->wallet->scan_txs(string_array(tx_hashes, num_tx_hashes, "tx_hashes"));
  });
}

monero_result monero_wallet_rescan_blockchain(::monero_wallet* wallet) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    // a rescan syncs the wallet from scratch, and its callbacks are done when the call returns
    callbacks_flush flush(*wallet->wallet, nullptr);
    wallet->wallet->rescan_blockchain();
  });
}

monero_result monero_wallet_rescan_spent(::monero_wallet* wallet) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->rescan_spent(); });
}

monero_result monero_wallet_get_height_by_date(::monero_wallet* wallet, uint16_t year, uint8_t month, uint8_t day, uint64_t* out_height) {
  if (!require(wallet, "wallet") || !require(out_height, "out_height")) return MONERO_ERROR;
  return guard([&] { *out_height = wallet->wallet->get_height_by_date(year, month, day); });
}

monero_result monero_wallet_start_mining(::monero_wallet* wallet, const uint64_t* num_threads, const bool* background_mining, const bool* ignore_battery) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    // the defaults of the docs, for every kind of wallet: a full wallet sets them in monero-cpp, and the wallet of a server sends what it gets,
    // which monero-wallet-rpc refuses without at least one thread
    uint64_t threads = num_threads != nullptr && *num_threads != 0 ? *num_threads : 1;
    wallet->wallet->start_mining(threads, background_mining != nullptr && *background_mining, ignore_battery != nullptr && *ignore_battery);
  });
}

monero_result monero_wallet_stop_mining(::monero_wallet* wallet) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] { wallet->wallet->stop_mining(); });
}

// ------------------------------ TRANSACTIONS ---------------------------------
// the models of monero-cpp point to their parents with shared_ptr (a tx to its block and its tx set, an output or a transfer to its tx),
// so a result is only freed after monero_utils::free() resets those pointers. The calls that return models free them once their JSON
// is built, with a scope handler, so that it runs when the call throws too

monero_result monero_wallet_get_txs(::monero_wallet* wallet, const char* query_json, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    // a query with a transfer, input or output query points to them and they point back. monero_utils::free() resets the
    // transfer and the output query, so the input query is reset here
    std::shared_ptr<monero::monero_tx_query> query;
    if (query_json) query = tx_query_of(query_json);
    auto free_query = epee::misc_utils::create_scope_leave_handler([&] { release_tx_query(query); });
    auto txs = query ? wallet->wallet->get_txs(*query) : wallet->wallet->get_txs();
    auto blocks = monero_utils::get_blocks_from_txs(txs);
    auto free_blocks = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(blocks); });
    *out_json = dup_string(json_of_blocks(blocks));
  });
}

monero_result monero_wallet_get_tx(::monero_wallet* wallet, const char* tx_hash, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(tx_hash, "tx_hash") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    monero::monero_tx_query query;
    query.m_hashes.push_back(std::string(tx_hash));
    auto txs = wallet->wallet->get_txs(query);
    if (txs.empty()) return;
    auto blocks = monero_utils::get_blocks_from_txs(txs);
    auto free_blocks = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(blocks); });
    *out_json = dup_string(json_of_blocks(blocks));
  });
}

monero_result monero_wallet_get_transfers(::monero_wallet* wallet, const char* query_json, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    std::shared_ptr<monero::monero_transfer_query> query = transfer_query_of(query_json);
    auto free_query = epee::misc_utils::create_scope_leave_handler([&] { release_tx_query(query->m_tx_query); });
    auto transfers = wallet->wallet->get_transfers(*query);
    auto blocks = monero_utils::get_blocks_from_transfers(transfers);
    auto free_blocks = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(blocks); });
    *out_json = dup_string(json_of_blocks(blocks));
  });
}

monero_result monero_wallet_get_outputs(::monero_wallet* wallet, const char* query_json, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    std::shared_ptr<monero::monero_output_query> query = output_query_of(query_json);
    auto free_query = epee::misc_utils::create_scope_leave_handler([&] { release_tx_query(query->m_tx_query); });
    auto outputs = wallet->wallet->get_outputs(*query);
    auto blocks = blocks_of_outputs(outputs);
    auto free_blocks = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(blocks); });
    *out_json = dup_string(json_of_blocks(blocks));
  });
}

monero_result monero_wallet_create_tx(::monero_wallet* wallet, const char* config_json, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(config_json, "config_json") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    auto tx = wallet->wallet->create_tx(*model_json<monero::monero_tx_config>(config_json, "config"));
    auto free_tx = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(tx); });
    *out_json = dup_string(json_of_tx_set({tx}));
  });
}

monero_result monero_wallet_create_txs(::monero_wallet* wallet, const char* config_json, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(config_json, "config_json") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    // the transactions share one tx set, which holds the unsigned hex that sign_txs() takes
    auto txs = wallet->wallet->create_txs(*model_json<monero::monero_tx_config>(config_json, "config"));
    auto free_txs = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(txs); });
    if (txs.empty()) throw std::runtime_error("no transactions were created");
    *out_json = dup_string(json_of_tx_set(txs));
  });
}

monero_result monero_wallet_relay_tx(::monero_wallet* wallet, const char* tx_metadata, char** out_hash) {
  reset_out(out_hash);
  if (!require(wallet, "wallet") || !require(tx_metadata, "tx_metadata") || !require(out_hash, "out_hash")) return MONERO_ERROR;
  return guard([&] { *out_hash = dup_string(wallet->wallet->relay_tx(std::string(tx_metadata))); });
}

monero_result monero_wallet_relay_tx_json(::monero_wallet* wallet, const char* tx_json, char** out_hash) {
  reset_out(out_hash);
  if (!require(wallet, "wallet") || !require(tx_json, "tx_json") || !require(out_hash, "out_hash")) return MONERO_ERROR;
  return guard([&] { *out_hash = dup_string(wallet->wallet->relay_tx(tx_metadata_of_json(tx_json))); });
}

monero_result monero_wallet_relay_txs(::monero_wallet* wallet, const char* const* tx_metadatas, size_t num_tx_metadatas, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(json_of_strings(wallet->wallet->relay_txs(string_array(tx_metadatas, num_tx_metadatas, "tx_metadatas")))); });
}

monero_result monero_wallet_relay_txs_json(::monero_wallet* wallet, const char* txs_json, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(txs_json, "txs_json") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(json_of_strings(wallet->wallet->relay_txs(tx_metadatas_of_json(txs_json)))); });
}

monero_result monero_wallet_submit_txs(::monero_wallet* wallet, const char* signed_tx_hex, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(signed_tx_hex, "signed_tx_hex") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(json_of_strings(wallet->wallet->submit_txs(std::string(signed_tx_hex)))); });
}

monero_result monero_wallet_sign_txs(::monero_wallet* wallet, const char* unsigned_tx_hex, const char* expected_commitment, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(unsigned_tx_hex, "unsigned_tx_hex") || !require(out_json, "out_json")) return MONERO_ERROR;
  // only NULL skips the check: an empty string is no commitment that a describe answered, and letting it through would fail the match of every set
  if (expected_commitment != NULL && expected_commitment[0] == '\0') {
    set_last_error("expected_commitment must not be empty", MONERO_ERROR_INVALID_ARGUMENT);
    return MONERO_ERROR;
  }
  return guard([&] {
    // the txs of a signed set have no block, set or transfers, so nothing points back at them and there is nothing to release
    monero::monero_tx_set tx_set = wallet->wallet->sign_txs(std::string(unsigned_tx_hex),
        expected_commitment == NULL ? boost::optional<std::string>() : boost::optional<std::string>(expected_commitment));
    *out_json = dup_string(tx_set.serialize());
  });
}

monero_result monero_wallet_describe_tx_set(::monero_wallet* wallet, const char* tx_set_json, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(tx_set_json, "tx_set_json") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(describe_tx_set_json(*wallet->wallet, *tx_set_of_hex(tx_set_json))); });
}

monero_result monero_wallet_describe_unsigned_tx_set(::monero_wallet* wallet, const char* unsigned_tx_hex, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(unsigned_tx_hex, "unsigned_tx_hex") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    monero::monero_tx_set set;
    set.m_unsigned_tx_hex = std::string(unsigned_tx_hex);
    *out_json = dup_string(describe_tx_set_json(*wallet->wallet, set));
  });
}

monero_result monero_wallet_describe_multisig_tx_set(::monero_wallet* wallet, const char* multisig_tx_hex, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(multisig_tx_hex, "multisig_tx_hex") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    monero::monero_tx_set set;
    set.m_multisig_tx_hex = std::string(multisig_tx_hex);
    *out_json = dup_string(describe_tx_set_json(*wallet->wallet, set));
  });
}

monero_result monero_wallet_sweep_output(::monero_wallet* wallet, const char* config_json, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(config_json, "config_json") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    auto tx = wallet->wallet->sweep_output(*model_json<monero::monero_tx_config>(config_json, "config"));
    auto free_tx = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(tx); });
    *out_json = dup_string(json_of_tx_set({tx}));
  });
}

monero_result monero_wallet_sweep_dust(::monero_wallet* wallet, bool relay, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    auto txs = wallet->wallet->sweep_dust(relay);
    auto free_txs = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(txs); });
    *out_json = dup_string(json_of_tx_set(txs));
  });
}

monero_result monero_wallet_sweep_unlocked(::monero_wallet* wallet, const char* config_json, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(config_json, "config_json") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    auto txs = wallet->wallet->sweep_unlocked(*model_json<monero::monero_tx_config>(config_json, "config"));
    auto free_txs = epee::misc_utils::create_scope_leave_handler([&] { monero_utils::free(txs); });
    *out_json = dup_string(json_of_tx_sets(tx_sets_of(txs)));
  });
}

monero_result monero_wallet_move_to(::monero_wallet* wallet, const char* path, const char* password) {
  if (!require(wallet, "wallet") || !require(path, "path")) return MONERO_ERROR;
  return guard([&] {
    // the files that wallet2 makes get no permission for the group and the others, whatever the umask of the process is. The chmod below is for
    // the files that were already there
    monero_c::private_file_creation private_files;
    monero_c::secret_string wallet_password(password);
    wallet->wallet->move_to(std::string(path), wallet_password.get());
    make_wallet_files_private(*wallet->wallet);
  });
}

monero_result monero_wallet_get_payment_uri(::monero_wallet* wallet, const char* config_json, char** out_uri) {
  reset_out(out_uri);
  if (!require(wallet, "wallet") || !require(config_json, "config_json") || !require(out_uri, "out_uri")) return MONERO_ERROR;
  return guard([&] { *out_uri = dup_string(wallet->wallet->get_payment_uri(*model_json<monero::monero_tx_config>(config_json, "config"))); });
}

monero_result monero_wallet_parse_payment_uri(::monero_wallet* wallet, const char* uri, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(uri, "uri") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->parse_payment_uri(std::string(uri))->serialize()); });
}

monero_result monero_wallet_get_tx_key(::monero_wallet* wallet, const char* tx_hash, char** out_key) {
  reset_out(out_key);
  if (!require(wallet, "wallet") || !require(tx_hash, "tx_hash") || !require(out_key, "out_key")) return MONERO_ERROR;
  return guard([&] { *out_key = dup_secret(wallet->wallet->get_tx_key(std::string(tx_hash))); });
}

monero_result monero_wallet_check_tx_key(::monero_wallet* wallet, const char* tx_hash, const char* tx_key, const char* address, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(tx_hash, "tx_hash") || !require(tx_key, "tx_key") || !require(address, "address") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->check_tx_key(std::string(tx_hash), std::string(tx_key), std::string(address))->serialize()); });
}

monero_result monero_wallet_get_tx_proof(::monero_wallet* wallet, const char* tx_hash, const char* address, const char* message, char** out_signature) {
  reset_out(out_signature);
  if (!require(wallet, "wallet") || !require(tx_hash, "tx_hash") || !require(address, "address") || !require(out_signature, "out_signature")) return MONERO_ERROR;
  return guard([&] { *out_signature = dup_string(wallet->wallet->get_tx_proof(std::string(tx_hash), std::string(address), safe_str(message))); });
}

monero_result monero_wallet_check_tx_proof(::monero_wallet* wallet, const char* tx_hash, const char* address, const char* message, const char* signature, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(tx_hash, "tx_hash") || !require(address, "address") || !require(signature, "signature") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->check_tx_proof(std::string(tx_hash), std::string(address), safe_str(message), std::string(signature))->serialize()); });
}

monero_result monero_wallet_get_spend_proof(::monero_wallet* wallet, const char* tx_hash, const char* message, char** out_signature) {
  reset_out(out_signature);
  if (!require(wallet, "wallet") || !require(tx_hash, "tx_hash") || !require(out_signature, "out_signature")) return MONERO_ERROR;
  return guard([&] { *out_signature = dup_string(wallet->wallet->get_spend_proof(std::string(tx_hash), safe_str(message))); });
}

monero_result monero_wallet_check_spend_proof(::monero_wallet* wallet, const char* tx_hash, const char* message, const char* signature, bool* out_good) {
  if (!require(wallet, "wallet") || !require(tx_hash, "tx_hash") || !require(signature, "signature") || !require(out_good, "out_good")) return MONERO_ERROR;
  return guard([&] { *out_good = wallet->wallet->check_spend_proof(std::string(tx_hash), safe_str(message), std::string(signature)); });
}

monero_result monero_wallet_get_reserve_proof_wallet(::monero_wallet* wallet, const char* message, char** out_signature) {
  reset_out(out_signature);
  if (!require(wallet, "wallet") || !require(out_signature, "out_signature")) return MONERO_ERROR;
  return guard([&] { *out_signature = dup_string(wallet->wallet->get_reserve_proof_wallet(safe_str(message))); });
}

monero_result monero_wallet_get_reserve_proof_account(::monero_wallet* wallet, uint32_t account_idx, uint64_t amount, const char* message, char** out_signature) {
  reset_out(out_signature);
  if (!require(wallet, "wallet") || !require(out_signature, "out_signature")) return MONERO_ERROR;
  return guard([&] { *out_signature = dup_string(wallet->wallet->get_reserve_proof_account(account_idx, amount, safe_str(message))); });
}

monero_result monero_wallet_check_reserve_proof(::monero_wallet* wallet, const char* address, const char* message, const char* signature, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(address, "address") || !require(signature, "signature") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->check_reserve_proof(std::string(address), safe_str(message), std::string(signature))->serialize()); });
}

// -------------------------------- MULTISIG ----------------------------------

monero_result monero_wallet_is_multisig_import_needed(::monero_wallet* wallet, bool* out_needed) {
  if (!require(wallet, "wallet") || !require(out_needed, "out_needed")) return MONERO_ERROR;
  return guard([&] { *out_needed = wallet->wallet->is_multisig_import_needed(); });
}

monero_result monero_wallet_get_multisig_info(::monero_wallet* wallet, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    monero::monero_multisig_info info = wallet->wallet->get_multisig_info();
    // monero-cpp sets the three other fields for a multisig wallet only, so the memory of a plain one would go to the caller
    if (!info.m_is_multisig) {
      info.m_is_ready = false;
      info.m_threshold = 0;
      info.m_num_participants = 0;
    }
    *out_json = dup_string(info.serialize());
  });
}

monero_result monero_wallet_prepare_multisig(::monero_wallet* wallet, char** out_multisig_hex) {
  reset_out(out_multisig_hex);
  if (!require(wallet, "wallet") || !require(out_multisig_hex, "out_multisig_hex")) return MONERO_ERROR;
  return guard([&] { *out_multisig_hex = dup_string(wallet->wallet->prepare_multisig()); });
}

monero_result monero_wallet_make_multisig(::monero_wallet* wallet, const char* const* multisig_hexes, size_t num_multisig_hexes, int32_t threshold, const char* password, char** out_multisig_hex) {
  reset_out(out_multisig_hex);
  if (!require(wallet, "wallet") || !require(out_multisig_hex, "out_multisig_hex")) return MONERO_ERROR;
  return guard([&] {
    monero_c::secret_string wallet_password(password);
    *out_multisig_hex = dup_string(wallet->wallet->make_multisig(string_array(multisig_hexes, num_multisig_hexes, "multisig_hexes"), threshold, wallet_password.get()));
  });
}

monero_result monero_wallet_exchange_multisig_keys(::monero_wallet* wallet, const char* const* multisig_hexes, size_t num_multisig_hexes, const char* password, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    monero_c::secret_string wallet_password(password);
    *out_json = dup_string(wallet->wallet->exchange_multisig_keys(string_array(multisig_hexes, num_multisig_hexes, "multisig_hexes"), wallet_password.get()).serialize());
  });
}

monero_result monero_wallet_export_multisig_hex(::monero_wallet* wallet, char** out_multisig_hex) {
  reset_out(out_multisig_hex);
  if (!require(wallet, "wallet") || !require(out_multisig_hex, "out_multisig_hex")) return MONERO_ERROR;
  return guard([&] { *out_multisig_hex = dup_string(wallet->wallet->export_multisig_hex()); });
}

monero_result monero_wallet_import_multisig_hex(::monero_wallet* wallet, const char* const* multisig_hexes, size_t num_multisig_hexes, bool refresh_after_import, int32_t* out_num_imported) {
  if (!require(wallet, "wallet") || !require(out_num_imported, "out_num_imported")) return MONERO_ERROR;
  return guard([&] { *out_num_imported = wallet->wallet->import_multisig_hex(string_array(multisig_hexes, num_multisig_hexes, "multisig_hexes"), refresh_after_import); });
}

monero_result monero_wallet_sign_multisig_tx_hex(::monero_wallet* wallet, const char* multisig_tx_hex, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(multisig_tx_hex, "multisig_tx_hex") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(wallet->wallet->sign_multisig_tx_hex(std::string(multisig_tx_hex)).serialize()); });
}

monero_result monero_wallet_submit_multisig_tx_hex(::monero_wallet* wallet, const char* signed_multisig_tx_hex, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(signed_multisig_tx_hex, "signed_multisig_tx_hex") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(json_of_strings(wallet->wallet->submit_multisig_tx_hex(std::string(signed_multisig_tx_hex)))); });
}

// -------------------------------- RPC WALLETS -------------------------------

monero_result monero_wallet_rpc_connect(::monero_rpc_connection* connection, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(connection, "connection") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] { *out_wallet = wrap_shared(std::make_shared<monero::monero_wallet_rpc>(monero_c::connection_of(connection))); });
}

monero_result monero_wallet_rpc_open_wallet(::monero_wallet* wallet, const char* name, const char* wallet_password) {
  if (!require(wallet, "wallet") || !require(name, "name")) return MONERO_ERROR;
  return guard([&] {
    monero_c::secret_string secret(wallet_password);
    as_rpc(wallet).open_wallet(std::string(name), secret.get());
  });
}

monero_result monero_wallet_rpc_create_wallet(::monero_wallet* wallet, const char* config_json) {
  if (!require(wallet, "wallet") || !require(config_json, "config_json")) return MONERO_ERROR;
  return guard([&] { as_rpc(wallet).create_wallet(model_json<monero::monero_wallet_config>(config_json, "config")); });
}

monero_result monero_wallet_rpc_open(const char* uri, const char* username, const char* password, const char* name, const char* wallet_password, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(uri, "uri") || !require(name, "name") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    std::shared_ptr<monero::monero_wallet_rpc> rpc = rpc_client(uri, username, password);
    monero_c::secret_string secret(wallet_password);
    rpc->open_wallet(std::string(name), secret.get());
    *out_wallet = wrap_shared(rpc);
  });
}

monero_result monero_wallet_rpc_create_random(const char* uri, const char* username, const char* password, const char* name, const char* wallet_password, const char* language, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(uri, "uri") || !require(name, "name") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    auto config = rpc_config(name, wallet_password, language);
    config_wipe wipe_config(*config);
    *out_wallet = create_rpc_wallet(uri, username, password, config);
  });
}

monero_result monero_wallet_rpc_create_from_seed(const char* uri, const char* username, const char* password, const char* name, const char* wallet_password, const char* seed, const char* seed_offset, uint64_t restore_height, const char* language, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(uri, "uri") || !require(name, "name") || !require(seed, "seed") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    auto config = rpc_config(name, wallet_password, language);
    config_wipe wipe_config(*config);
    config->m_seed = mnemonic_of(seed);
    config->m_seed_offset = safe_str(seed_offset);
    config->m_restore_height = restore_height;
    *out_wallet = create_rpc_wallet(uri, username, password, config);
  });
}

monero_result monero_wallet_rpc_create_from_keys(const char* uri, const char* username, const char* password, const char* name, const char* wallet_password, const char* address, const char* private_view_key, const char* private_spend_key, uint64_t restore_height, const char* language, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(uri, "uri") || !require(name, "name") || !require(address, "address") || !require(private_view_key, "private_view_key") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    auto config = rpc_config(name, wallet_password, language);
    config_wipe wipe_config(*config);
    config->m_primary_address = std::string(address);
    config->m_private_view_key = std::string(private_view_key);
    config->m_private_spend_key = safe_str(private_spend_key);
    config->m_restore_height = restore_height;
    *out_wallet = create_rpc_wallet(uri, username, password, config);
  });
}

monero_result monero_wallet_rpc_stop(::monero_wallet* wallet) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] { as_rpc(wallet).stop(); });
}

monero_result monero_wallet_rpc_get_seed_languages(::monero_wallet* wallet, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(json_of_strings(as_rpc(wallet).get_seed_languages())); });
}

monero_result monero_wallet_rpc_get_connection(::monero_wallet* wallet, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] { *out_json = dup_string(as_rpc(wallet).get_rpc_connection()->serialize()); });
}

monero_result monero_wallet_rpc_set_poll_period(::monero_wallet* wallet, uint64_t period_ms) {
  if (!require(wallet, "wallet")) return MONERO_ERROR;
  return guard([&] {
    check_period_ms(period_ms);
    as_rpc(wallet).set_poll_period_in_ms(period_ms);
  });
}

monero_result monero_wallet_rpc_get_balances(::monero_wallet* wallet, const uint32_t* account_idx, const uint32_t* subaddress_idx, char** out_json) {
  reset_out(out_json);
  if (!require(wallet, "wallet") || !require(out_json, "out_json")) return MONERO_ERROR;
  return guard([&] {
    std::shared_ptr<monero::monero_subaddress> balances = as_rpc(wallet).get_balances(optional_of(account_idx), optional_of(subaddress_idx));
    *out_json = dup_string(balances ? balances->serialize() : std::string("null"));
  });
}

monero_result monero_wallet_rpc_set_daemon_connection(::monero_wallet* wallet, const char* connection_json, bool is_trusted, const char* ssl_options_json) {
  if (!require(wallet, "wallet") || !require(connection_json, "connection_json")) return MONERO_ERROR;
  return guard([&] {
    boost::optional<monero::ssl_options> options;
    if (ssl_options_json != nullptr && ssl_options_json[0] != '\0') options = *model_json<monero::ssl_options>(ssl_options_json, "ssl_options");
    as_rpc(wallet).set_daemon_connection(model_json<monero::monero_rpc_connection>(connection_json, "connection"), is_trusted, options);
  });
}

// -------------------------------- LIGHT WALLETS -------------------------------

monero_result monero_wallet_light_create(const char* config_json, ::monero_rpc_connection* connection, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(config_json, "config_json") || !require(connection, "connection") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    std::shared_ptr<monero::monero_wallet_config> config = light_config_of(config_json);
    config_wipe wipe_config(*config);
    std::unique_ptr<monero::monero_wallet> wallet(monero::monero_wallet_light::create_wallet(*config, monero_c::connection_of(connection)));
    bool regtest = config->m_regtest != boost::none && *config->m_regtest;
    *out_wallet = wrap(std::move(wallet), regtest ? MONERO_UTILS_NETWORK_REGTEST : static_cast<int32_t>(*config->m_network_type));
  });
}

monero_result monero_wallet_light_open(const char* config_json, ::monero_rpc_connection* connection, ::monero_wallet** out_wallet) {
  reset_out(out_wallet);
  if (!require(config_json, "config_json") || !require(connection, "connection") || !require(out_wallet, "out_wallet")) return MONERO_ERROR;
  return guard([&] {
    std::shared_ptr<monero::monero_wallet_config> config = light_config_of(config_json);
    config_wipe wipe_config(*config);
    std::unique_ptr<monero::monero_wallet> wallet(monero::monero_wallet_light::open_wallet(*config, monero_c::connection_of(connection)));
    bool regtest = config->m_regtest != boost::none && *config->m_regtest;
    *out_wallet = wrap(std::move(wallet), regtest ? MONERO_UTILS_NETWORK_REGTEST : static_cast<int32_t>(*config->m_network_type));
  });
}

monero_result monero_wallet_light_wallet_exists(const char* config_json, ::monero_rpc_connection* connection, bool* out_exists) {
  if (!require(config_json, "config_json") || !require(connection, "connection") || !require(out_exists, "out_exists")) return MONERO_ERROR;
  return guard([&] {
    std::shared_ptr<monero::monero_wallet_config> config = light_config_of(config_json);
    config_wipe wipe_config(*config);

    // a config with neither a seed nor keys has no address to ask the server about
    if (config->m_seed == boost::none && config->m_primary_address == boost::none) {
      throw std::invalid_argument("Wallet config must have a seed or keys to ask the server about");
    }
    *out_exists = monero::monero_wallet_light::wallet_exists(*config, monero_c::connection_of(connection));
  });
}

monero_result monero_wallet_light_get_unrefined_spend_count(::monero_wallet* wallet, uint64_t* out_count) {
  if (!require(wallet, "wallet") || !require(out_count, "out_count")) return MONERO_ERROR;
  return guard([&] { *out_count = as_light(wallet).get_unrefined_spend_count(); });
}

} // extern "C"
