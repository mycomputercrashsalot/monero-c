# Changelog

## 0.5.0-alpha.4 (2026-12-16)

### Added

* The post-quantum envelope registry through the C surface: the hybrid X25519 + ML-KEM-768 envelope, the authenticated wrapper (Ed25519 + ML-DSA-65 hybrid signature), the three-way combiner (X25519 + ML-KEM-768 + ML-KEM-1024, survives any two assumptions falling), and the four-way combiner with HQC-128 (survives a full break of structured lattices). PQClean (ML-KEM-768/1024, ML-DSA-65) is vendored and pinned; liboqs 0.16.0 builds from the pinned tarball with the HQC family enabled.
* The hardening batteries over the PQ surface: the null-input battery over every function, the dudect constant-time battery, the fuzz walk, and a second SLH-DSA verification through liboqs-sig that shares no code with the first.
* The pq test fleet in the CI: the liboqs build at the pinned digest and the ten pq test targets in the ctest run. The runners without liboqs compile the hqc leg out and the four-way combiner answers the uniform failure (the gate is `MONERO_C_PQ_NO_HQC`).

## 0.5.0-alpha.3 (2026-12-06)

### Fixed

* `monero_wallet_relay_txs()` names the transactions that already relayed when a later transaction of the set
  fails to parse, which the error of a partial relay answers with its hashes on every path and not only the paths
  that reach the relay.
* The factories of the wallets hold the wallet they build in a `unique_ptr`, which an exception after the
  allocation no longer leaks, and the wrong password of a keys wallet releases what it built.
* A key image that a server answers is checked at the parse as a hex string of 64 characters, which the frozen
  identity of an output reads before the wallet acts on it.
* The leak sanitizer of the CI suppresses the static initializations of the vendored monero, whose checkpoints
  and client factories are built once per process and never freed by design.

## 0.5.0-alpha.2 (2026-12-04)

### Fixed

* `monero_wallet_describe_tx_set()` no longer refuses a wallet that only reads: the describe of an unsigned set needs
  the view key alone, which the commitment it answers is taken with, so a wallet that only reads can describe the set
  that it built and hand the commitment to the wallet that signs. The guard stays on the sign, which needs the spend key.
* The builds of macOS name their deployment target for cmake, which the SDK of the macos-26 runner would else raise to
  its own floor, and the library checks read their artifacts on the pools that answer.
* The tests of .NET name the minor of the ABI that the binding loads.

## 0.5.0-alpha.1 (2026-12-02)

### Breaking changes

* `monero_wallet_sign_txs()` takes `expected_commitment` after `unsigned_tx_hex`, the "unsignedCommitment" that `monero_wallet_describe_tx_set()`
  answered for the same set, and refuses a set that does not match it, so the set that signs is the set that was described. NULL skips the check, and
  an empty string is refused. It changes the signature of the function: a program built with the headers of 0.4.x has to be rebuilt.

### Fixed

* The files of a full wallet are never readable for the group and the others, not even for the time between their creation and the `chmod` that came
  after it. The calls that write them (creation, `monero_wallet_save()`, `monero_wallet_close()` with save, `monero_wallet_change_password()` and
  `monero_wallet_move_to()`) run with a umask of 077, and put back the one that was there when the last of them returns. The umask belongs to the process,
  so a file that another thread of the program makes meanwhile gets the same permissions. The `chmod` stays, for the files that were already there.

### Changed

* `monero_wallet_check_tx_key()` answers a check that is not good for a key that the transaction did not sign with or an address that the transaction
  did not pay, instead of a check that is always good when the call does not fail. A not-good check still says where the transaction is and how much
  the address received with it, which is zero. The change follows the monero-cpp that this release carries, and a binding that tests the answer of a
  key that is not the one of the transaction has to read `is_good` as false.

* `monero_wallet_open()` takes the permission of the group and the others away from the wallet file and its `.keys` file when they have it and belong to
  the user that opens the wallet, so a wallet that was made with a looser umask, or by another program, is for its owner after the first open. A mode
  0644 becomes 0600, and the owner bits stay as they are. The open doesn't fail if the mode can't be changed, and a wallet that doesn't open is left as it was.

### Added

The functions that monero-python and monero-java have in the interface of their wallet and that the ABI did not, found by comparing the headers with
monero-cpp, monero-java, monero-python and monero-ts. A program that is built with these headers needs a library that has them.

* `monero_wallet_get_new_key_images_from_last_import()`, the key images of the outputs that the wallet imported last, as a JSON array. They are the
  ones that `monero_wallet_export_key_images()` exports with `all` false, which is what monero-java asks the server for.
* `monero_wallet_get_tx()`, one transaction of the wallet by its hash, in its block as `monero_wallet_get_txs()` returns it, and NULL for a hash that the
  wallet doesn't have.
* `monero_wallet_describe_unsigned_tx_set()` and `monero_wallet_describe_multisig_tx_set()`, which describe a transaction set that has only its hex, with
  no JSON to build.
* `monero_wallet_set_account_label()`, the label of an account, which is the label of its primary address.

## 0.4.0-alpha.1 (2026-11-11)

The fourth alpha of the C ABI, version 0.4.0. No function, struct or enum changed, so a program built with the headers of 0.3.x runs as it is, but
the JSON of ten calls has the shape that the bridge of monero-java gives, and a program that reads it has to change. `monero_utils_get_abi_version()`
returns 0.4.0, and a binding should ask for 0.4.x.

### Breaking changes

* Lists in objects. `monero_wallet_get_accounts()`, `monero_wallet_get_subaddresses()` and `monero_wallet_get_address_book_entries()` return
  `{"accounts":[...]}`, `{"subaddresses":[...]}` and `{"entries":[...]}`, and no longer a plain array. The other lists (the key images, the notes, the
  hashes, the seed languages) are arrays as they were.
* Tx sets. `monero_wallet_create_tx()`, `monero_wallet_create_txs()`, `monero_wallet_sweep_output()`, `monero_wallet_sweep_dust()`,
  `monero_wallet_sign_txs()` and `monero_wallet_describe_tx_set()` return their tx set, the object with `txs` and the hex, and no longer
  `{"txSets":[{...}]}`. `monero_wallet_sweep_unlocked()` still returns `{"txSets":[...]}`, because it can make more than one set.
  `monero_wallet_sweep_dust()` returns `{}` when there is no dust, where it returned `{"txSets":[]}`. What they return still goes as it is into
  `monero_wallet_relay_tx_json()`, `monero_wallet_relay_txs_json()` and `monero_wallet_describe_tx_set()`, which take both forms.
* Outputs of the daemon. `monero_daemon_get_outputs()` returns `{"blocks":[...]}`, with each output in the `outputs` of its tx and each tx in the
  block of its height, and no longer an array of outputs. A tx has its `hash` and its `isLocked` flag, and a block its `height`. The blocks come in
  the order that they first appear in the outputs, so match the outputs by `amount` and `index`.

### Added

* `monero_wallet_get_txs()`, `monero_wallet_get_transfers()` and `monero_wallet_get_outputs()` take the query as monero-java sends it, rooted at a
  block, such as `{"txs":[{"isConfirmed":true,"transferQuery":{"isIncoming":true}}]}`, as well as the flat forms. A JSON with `txs` was read as a
  flat query, and it matched everything.

### Fixed

* `monero_daemon_get_outputs()` releases the models of its result once it has serialized them, as the other calls of the daemon do. They were left
  in cycles of shared pointers.

### Security and release artifacts

* On POSIX systems, full-wallet files and their `.keys` files are restricted to owner read/write (`0600`) after creation, save, password change and
  move. Calls report an error if the permissions cannot be set; opening an existing wallet alone does not change its permissions.
* `monero_wallet_create()` wipes monero-c's temporary configuration JSON, parsed values and config copies after use. It does not overwrite the
  caller's input buffer or erase secrets retained by the wallet.
* Linux and Android builds enable compiler hardening flags where supported. CI checks Linux artifacts for stack canaries, FORTIFY, full RELRO and
  a non-executable stack. Linux ELF libraries export only `monero_*` symbols; Linux and macOS release libraries are stripped.
* Release assets carry GitHub build provenance attestations; see [SECURITY.md](./SECURITY.md) for verification.

## 0.3.0-alpha.1 (2026-11-10)

The third alpha of the C ABI, version 0.3.0. It adds the functions that monero-cpp had and the ABI did not, and it changes the signature of five
functions: a program built with the headers of 0.2.x has to be rebuilt. `monero_utils_get_abi_version()` returns 0.3.0, and a binding should ask
for 0.3.x. The JSON is the one of 0.2.x.

### Breaking changes

* `monero_daemon_connect()` takes `zmq_uri` after `proxy_uri`, the ZMQ endpoint of the daemon (NULL for none).
* Accounts of any wallet. `monero_wallet_get_accounts()` takes `tag` (NULL for all the accounts) and `skip_balances`, and
  `monero_wallet_get_account()` and `monero_wallet_get_subaddresses()` take `skip_balances`. The wallet of a server (`monero_wallet_rpc_*`) and a
  full wallet use the same functions, so `monero_wallet_rpc_get_accounts()`, `monero_wallet_rpc_get_account()` and
  `monero_wallet_rpc_get_subaddresses()` are removed.

### Added

* `monero_last_error_rpc_code()`, the JSON-RPC code of the last failure of the thread when it is a `MONERO_ERROR_RPC` (the HTTP status if the server did not answer with a JSON-RPC error, -1 if there is no code), and 0 for any other.
* `monero_wallet_get_keys_file_buffer()`, `monero_wallet_get_cache_file_buffer()` and `monero_wallet_open_data()`, to export a full wallet as the
  bytes of its keys file and its cache file, and to open it from them with no file.
* `monero_utils_get_default_ringdb_path()`, the default directory of the ring database for a network.
* `monero_wallet_get_listeners()`, the listeners that are registered in a wallet.
* `monero_daemon_is_connected()`, which asks the daemon whether it answers.

### Changed

* monero-cpp is updated to its master. A wallet of a regtest chain of 1000 blocks or more no longer skips the hashes below the checkpoint of
  mainnet when it syncs from a start height: wallet2 asks the daemon whether the checkpoint is on the chain before it uses it, so
  `monero_wallet_sync()` from a start height fetches the blocks from that height on any chain.
* `monero_wallet_get_multisig_info()` of a wallet that is not multisig gives `isReady` false and a threshold and a number of participants of 0, and no
  longer the bytes that were on the stack.
* The docs of `monero_wallet_get_daemon_height()`, `monero_wallet_get_daemon_max_peer_height()` and `monero_wallet_is_daemon_synced()` say that wallet2 keeps
  the heights of the daemon for 30 seconds, so they can be 30 seconds late.
* The docs of `monero_last_error_code()` and `MONERO_ERROR_IO` say what the code does: a daemon that doesn't answer, a file that doesn't exist, a
  mnemonic that isn't valid and a closed wallet are `MONERO_ERROR_GENERIC`, because monero-cpp throws its plain exception for them, and
  `MONERO_ERROR_IO` is for the error of the system on a file or a socket. The header said that a network failure was `MONERO_ERROR_IO`.

### Fixed

* `monero_wallet_remove_listeners()` and the calls that wait for the callbacks of a wallet (`monero_wallet_sync()`, `monero_wallet_close()`) no longer
  read a wallet listener that another thread frees meanwhile with `monero_wallet_listener_free()`. They found the listeners by the address that
  monero-cpp gave and read them after the free. A listener handle now holds its state with a shared pointer, and the calls keep it alive while they use it.

## 0.2.2-alpha.1 (2026-11-09)

Fixes of the wallet that monero-kotlin found with its tests, and the corrected docs of the ABI. The library, the headers and the C ABI are those of
0.2.1-alpha.1, and `monero_utils_get_abi_version()` returns 0.2.2: the patch version follows the release, and no function, struct or enum changed. A
binding that asks for 0.2.x keeps working.

### Fixed

* `monero_wallet_scan_txs()` and `monero_wallet_rescan_blockchain()` return after the callbacks they caused have returned, as `monero_wallet_sync()`
  and `monero_wallet_close()` do. A rescan notifies the outputs that the wallet finds again, and no block or progress.
* The JSON that a wallet listener gets for an output keeps the `extra` and the `isMinerTx` of its transaction, which monero-cpp has for an output
  that the wallet receives or spends. The transaction of an output that unlocks still has neither its version nor its extra.
* `monero_wallet_start_mining()` gives the defaults of its docs to the wallet of a server too: one thread for NULL or 0, no mining in the
  background and none on battery. monero-wallet-rpc refused to start without a thread.

### Changed

* The docs of the C ABI: the docstrings that did not match the code are fixed, they open with an imperative verb, and they say what the functions
  do with NULL and with the outputs of a failed call. The enums and the version macros are documented, and `monero_wallet_rescan_blockchain()`
  says that it keeps the tx keys and the tx notes, and loses the destinations of the transactions that the wallet sent.

## 0.2.1-alpha.1 (2026-11-01)

The first release with the packages for Android, the JVM, Dart, CMake and Linux, and Apple, besides the NuGet package. The library, the headers and
the C ABI are those of 0.2.0-alpha.1, and `monero_utils_get_abi_version()` returns 0.2.1: the patch version follows the release, and no function, struct
or enum changed. A binding that asks for 0.2.x keeps working.

### Added

* `monero-native-android`, an Android archive (AAR) with `libmonero_c.so` for `arm64-v8a` and `x86_64`, the headers as a Prefab package and the
  licenses, built by `packaging/android`. The release has it with its POM, and the archives `monero-c-<version>-android-arm64` and
  `-android-x86_64` with the library, the headers and the licenses. See [packaging/android](packaging/android/README.md).
* `monero-native-jvm`, a JAR with `libmonero_c` and libusb for Linux (x86-64, ARM64), macOS (Intel, Apple silicon) and Windows, in folders named as
  the resource prefix of JNA, and the licenses. It has no classes. The release has it with its POM, and the CI loads the library from it
  and reads the ABI version. See [packaging/jvm](packaging/jvm/README.md).
* `monero_native`, a Dart package with a build hook that bundles `libmonero_c` for Linux, macOS, Windows and Android. The hook downloads the archive
  of the release of its version and checks its SHA-256 against the `checksums.txt` of the package. The release has the package as
  `monero_native-<version>.tar.gz`, ready for `dart pub publish`. See [packaging/dart](packaging/dart/README.md).
* Install rules for CMake: `cmake --install` puts the shared library, the headers, `find_package(monero_c)` (the target `monero_c::monero_c`) and
  `monero_c.pc` in a prefix, and CPack makes a `.deb` or an `.rpm`. The release has the `.deb` for x86-64 and ARM64. `MONERO_C_INSTALL=OFF`
  leaves the rules out. See [packaging/cmake](packaging/cmake/README.md).
* `MoneroC.xcframework`, the macOS libraries as one universal XCFramework with the headers, a module map for `import MoneroC` and libusb next to
  the library, zipped for a Swift `binaryTarget`. The CI builds a C and a Swift program against it. There is no iOS slice. See
  [packaging/apple](packaging/apple/README.md).

## 0.2.0-alpha.1 (2026-10-31)
(wallet: light wallets behind the C ABI)

The second alpha of the C ABI, version 0.2.0, and of `Monero.Native`. It changes the ABI: a program built with the headers of 0.1.0 has to be
rebuilt, and the callbacks of a wallet are delivered in another way. `monero_utils_get_abi_version()` tells which version a library has, and a
binding should ask for 0.2.x. The JSON is the one of 0.1.0-alpha.1.

### Breaking changes

* `struct_size`. `monero_wallet_listener_callbacks` and `monero_daemon_listener_callbacks` start with `uint32_t struct_size`, which the
  program sets to the `sizeof` of its struct. `monero_wallet_listener_create()` and `monero_daemon_listener_create()` copy only that many
  bytes, and fail with `MONERO_ERROR_INVALID_ARGUMENT` if it is 0 or doesn't reach `user_data`. A later version can add callbacks at the end
  of the struct and a program built with these headers keeps working: a callback that its struct doesn't have is NULL.
* Callbacks of a wallet. The notifications of a wallet go into a queue of the listener, and a thread of the listener calls the callbacks one
  at a time and in order, with no lock of the wallet held. A callback can call the wallet: `monero_wallet_get_balance()` and the other calls
  that need what a sync holds wait until the sync is done, and the sync doesn't wait for the callback. Until now such a call never returned.
  `monero_wallet_sync()` and `monero_wallet_close()` return after the callbacks they caused, no callback of a listener starts after
  `monero_wallet_remove_listener()` returns, and a callback can remove or free its own listener. A sync progress and a balance that wait are
  replaced by the newer one, more than 100000 waiting new blocks drop the oldest, and an output is never dropped. The listeners of the daemon
  are as they were.

### Added

* `monero_last_error_code()` returns the kind of the last failure of the thread: none, generic, invalid argument, out of memory, RPC or I/O. It
  comes from the type of the exception. The checks of monero-c and the `validate_` functions are invalid arguments, with the same messages.
  What monero-cpp throws as a plain error, a network failure included, is generic.
* `monero_utils_free_secret()` overwrites a string and frees it. Use it for the seed, the private keys and the tx key. Those getters wipe
  the copy that monero-cpp returned, and the passwords, seeds and keys that monero-c copies from its arguments are wiped when the call ends.
* `monero_wallet_wait_for_next_block_timeout()` and `monero_daemon_wait_for_next_block_header_timeout()` wait for a block for at most a number
  of milliseconds, from 1 to 2147483647. A timeout is a success with `out_timed_out` set, so a task that can be cancelled waits again.
* `MONERO_C_STATIC`, to define before the headers when a program links `libmonero_c.a` on Windows, where they declare the functions as
  imported from a DLL otherwise. The target `monero_c-static` of CMake defines it. `monero_c_static_unit_tests` links the archive.

The functions go from 291 to 295.

### Changed

* monero-cpp is updated: monero-project v0.18.5.4, and the notes of the txs are written with the cache of the wallet.
* The macOS libraries are built with `openssl@3` and with unbound 1.22.0 built from source, as on Linux, because the unbound of Homebrew is
  built with OpenSSL 4, which Boost 1.85 does not build with.
* `native/Monero.Native.csproj` doesn't build the library while an IDE loads the project. Rider and Visual Studio run a design-time build to
  sync a solution, and that build started the native build, which takes hours. A Build Solution still builds it.

### Known limits

* Threads. Don't use one wallet handle from two threads at once. Adding, removing and freeing the same listener from two threads can race,
  so a binding keeps one native listener per wallet. See [Thread Safety](docs/thread-safety.md).
* Cancelling. `monero_wallet_wait_for_next_block()` and `monero_daemon_wait_for_next_block_header()` can't be stopped, so use the
  functions with a timeout.
* Errors. A network failure and most of the validation errors of monero-cpp are `MONERO_ERROR_GENERIC`, since monero-cpp throws one
  type for them. There is no code for "not supported".
* Secrets. The JSON text and the parse tree of `monero_wallet_create()`, and the copies that monero-cpp and wallet2 keep, are not wiped.
* Nodes. A node that answers with JSON nested thousands of levels deep can crash the client, because monero-cpp parses the answers with a
  recursive parser. Connect to nodes that you trust.
* Memory. `monero_wallet_open()` with a wrong password leaks about 200 KB, a query of txs that filters some out leaks about 190 KB
  for 100 txs, and `monero_wallet_get_outputs()` with an `inputQuery` in its `txQuery` leaks about 1.5 KB. All three are in monero-cpp.
* Transactions. The ring size of the config is ignored, and the ring is always 16. The multisig test goes as far as the exchange of keys,
  and doesn't sign a multisig tx.
* Wallets. A wallet that `monero_wallet_create()` connected to a daemon doesn't see, for tens of seconds, the blocks that the daemon
  gets after that. `monero_wallet_get_multisig_info()` returns whatever the memory had in the threshold and the number of participants of a
  wallet that is not multisig.
* Platforms. Linux needs glibc 2.34 or newer. There is no musl, iOS or Linux ARM32, and the Android build is not in the package. On
  Windows, the DLL exports about 1,100 symbols of Boost besides the C ABI, the paths of wallets with characters that are not ASCII are
  not tested, and the build uses the MSYS2 libraries at the version that the repository has the day it builds.

The open items are in [`TODO.md`](TODO.md).

## 0.1.0-alpha.1 (2026-10-16)

The first alpha of the C ABI, version 0.1.0, and of `Monero.Native`, the NuGet package that carries the library for .NET. It is a
prerelease: the C API and the JSON can still change between versions, and `monero_utils_get_abi_version()` tells which one a program has.

### What it has

* 291 functions for the daemon, the full wallet, the wallet that only has the keys, the wallet RPC client, the RPC connections, multisig,
  and the utilities. The headers and the [API documentation](https://libmonero.github.io/monero-c/) describe each one.
* Results with their context, as the bridge of monero-java has them: the txs, the transfers and the outputs come in `{"blocks":[...]}`,
  the calls that make txs return `{"txSets":[...]}`, and the listeners get the output in its tx and its block. See [Results with context](docs/results.md).
* `Monero.Native 0.1.0-alpha.1` for `linux-x64`, `linux-arm64`, `win-x64`, `osx-x64` and `osx-arm64`, with the third-party notices. The
  platforms and what each needs are in [the README of the package](packaging/dotnet-core/README.md).
* Unit tests on every platform, integration tests on a regtest node and a `monero-wallet-rpc` server on Linux x64, the C# tests on
  Ubuntu 22.04 and 24.04, Debian 12 (x86_64 and arm64), Windows and macOS (arm64 and x86_64), and the sanitizers on Linux. Some of the
  unit tests only look for crashes and leaks: every function is called with a NULL in each pointer, with the largest numbers and with long
  texts, the functions that read JSON, hex or binary get mutations of valid inputs, and the functions run from several threads.

### Known limits

* Threads. Don't use one wallet handle from two threads at once. Adding, removing and freeing the same listener from two threads can race,
  so a binding keeps one native listener per wallet. A wallet callback runs under the lock of the wallet, so `monero_wallet_get_balance()`,
  `monero_wallet_get_unlocked_balance()`, `monero_wallet_get_txs()`, `monero_wallet_get_outputs()` and `monero_wallet_get_accounts()` called
  from it never return. See [Thread Safety](docs/thread-safety.md).
* Cancelling. `monero_wallet_wait_for_next_block()` can't be stopped until a block comes.
* Errors. A failure is `MONERO_ERROR` and a message, with no code, and the callback structs have no size field. Both will change the ABI before 1.0.
* Secrets. The seed and the keys that the library copies are not wiped from its memory when they are released.
* Nodes. A node that answers with JSON nested thousands of levels deep can crash the client, because monero-cpp parses the answers with a
  recursive parser. Connect to nodes that you trust.
* Memory. `monero_wallet_open()` with a wrong password leaks about 200 KB, a query of txs that filters some out leaks about 190 KB
  for 100 txs, and `monero_wallet_get_outputs()` with an `inputQuery` in its `txQuery` leaks about 1.5 KB. All three are in monero-cpp.
* Transactions. The ring size of the config is ignored, and the ring is always 16. The multisig test goes as far as the exchange of keys,
  and doesn't sign a multisig tx.
* Wallets. A wallet that `monero_wallet_create()` connected to a daemon doesn't see, for tens of seconds, the blocks that the daemon
  gets after that. `monero_wallet_get_multisig_info()` returns whatever the memory had in the threshold and the number of participants of a
  wallet that is not multisig.
* Platforms. Linux needs glibc 2.34 or newer. There is no musl, Android, iOS or Linux ARM32. On Windows, the paths of wallets with
  characters that are not ASCII are not tested, and the Windows build uses the MSYS2 libraries at the version that the repository has the
  day it builds.

The open items are in [`TODO.md`](TODO.md).
