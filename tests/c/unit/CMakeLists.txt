add_executable(monero_c_utils_unit_tests monero_c_utils_unit_tests.c)
target_link_libraries(monero_c_utils_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_daemon_unit_tests monero_c_daemon_unit_tests.c)
target_link_libraries(monero_c_daemon_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_wallet_unit_tests monero_c_wallet_unit_tests.c)
target_link_libraries(monero_c_wallet_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_wallet_keys_unit_tests monero_c_wallet_keys_unit_tests.c)
target_link_libraries(monero_c_wallet_keys_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_wallet_offline_unit_tests monero_c_wallet_offline_unit_tests.c)
target_link_libraries(monero_c_wallet_offline_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_wallet_multisig_unit_tests monero_c_wallet_multisig_unit_tests.c)
target_link_libraries(monero_c_wallet_multisig_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_rpc_connection_unit_tests monero_c_rpc_connection_unit_tests.c)
target_link_libraries(monero_c_rpc_connection_unit_tests PRIVATE monero_c monero_c_test_common)

# links the static library, to check what a program that does so finds: on Windows the functions are not imported from a DLL, and the closure of
# the static archives is complete. The other tests use the DLL or the shared library
add_executable(monero_c_static_unit_tests monero_c_static_unit_tests.c)
target_link_libraries(monero_c_static_unit_tests PRIVATE monero_c-static monero_c_test_common "$<$<BOOL:${OQS_LIBRARY}>:${CMAKE_SOURCE_DIR}/src/utils/liboqs/lib/liboqs.a>" OpenSSL::Crypto)

add_executable(monero_c_abi_unit_tests monero_c_abi_unit_tests.c)
target_link_libraries(monero_c_abi_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_arguments_unit_tests monero_c_arguments_unit_tests.c)
target_link_libraries(monero_c_arguments_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_fuzz_unit_tests monero_c_fuzz_unit_tests.c)
target_link_libraries(monero_c_fuzz_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_threads_unit_tests monero_c_threads_unit_tests.c)
target_link_libraries(monero_c_threads_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_pq_unit_tests monero_c_pq_unit_tests.c)
target_link_libraries(monero_c_pq_unit_tests PRIVATE monero_c monero_c_test_common "$<$<BOOL:${OQS_LIBRARY}>:${OQS_LIBRARY}>" OpenSSL::Crypto)

# links the static library, whose objects carry the PQClean symbols that the shared library keeps
# internal: the known-answer vectors of the official suite run against the vendored implementation
# the conformance suite of the C++ binding over the c ABI: the vectors of the program and the
# heavy invariants -- the concurrency, the big payloads, the chain, and the matrix
add_executable(monero_c_pq_cpp_unit_tests monero_c_pq_cpp_unit_tests.cpp monero_c_pq_cpp_binding.cpp)
target_link_libraries(monero_c_pq_cpp_unit_tests PRIVATE monero_c monero_c_test_common)
# the vectors' absolute path baked at build time: the conformance corpus sits beside this
# worktree (../pq-conformance/vectors from the source root), and the binary answers from any
# working directory the ctest or a reviewer runs it from -- the cwd-relative candidates were
# the fiction the process red team found, because ctest runs from the build's test directory
target_compile_definitions(monero_c_pq_cpp_unit_tests PRIVATE
    MONERO_PQ_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../../../pq-conformance/vectors")

# the second and third registry entries: the authenticated envelope and the three-way combiner
add_executable(monero_c_pq_registry_unit_tests monero_c_pq_registry_unit_tests.c)
target_link_libraries(monero_c_pq_registry_unit_tests PRIVATE monero_c monero_c_test_common)

# the constant-time battery of the depth wave: the dudect-style Welch t-test
add_executable(monero_c_pq_dudect_unit_tests monero_c_pq_dudect_unit_tests.c)
target_link_libraries(monero_c_pq_dudect_unit_tests PRIVATE monero_c-static monero_c_test_common "$<$<BOOL:${OQS_LIBRARY}>:${OQS_LIBRARY}>" OpenSSL::Crypto m)
target_include_directories(monero_c_pq_dudect_unit_tests PRIVATE ${CMAKE_SOURCE_DIR}/src)

add_executable(monero_c_pq_fuzz_unit_tests monero_c_pq_fuzz_unit_tests.c)
target_link_libraries(monero_c_pq_fuzz_unit_tests PRIVATE monero_c monero_c_test_common)

add_executable(monero_c_pq_kat_unit_tests monero_c_pq_kat_unit_tests.c)
target_link_libraries(monero_c_pq_kat_unit_tests PRIVATE monero_c-static monero_c_test_common "$<$<BOOL:${OQS_LIBRARY}>:${OQS_LIBRARY}>" OpenSSL::Crypto)
target_include_directories(monero_c_pq_kat_unit_tests PRIVATE ${CMAKE_SOURCE_DIR}/src)

# the liboqs differential of the fifth implementation family: a code lineage that shares
# nothing with bouncy castle, pqclean, or the jdk, agreeing on the keys, the ciphertexts,
# and the secrets -- the approved plan's move one
# the oqs differential: the runners without liboqs skip it, the shared-linked pq tests still hold the surface
if(OQS_LIBRARY AND OQS_INCLUDE_DIR)
add_executable(monero_c_pq_oqs_unit_tests monero_c_pq_oqs_unit_tests.c)
target_link_libraries(monero_c_pq_oqs_unit_tests PRIVATE monero_c-static monero_c_test_common ${OQS_LIBRARY} OpenSSL::Crypto)
target_include_directories(monero_c_pq_oqs_unit_tests PRIVATE ${CMAKE_SOURCE_DIR}/src ${OQS_INCLUDE_DIR})
add_test(NAME monero_c_pq_oqs_unit_tests COMMAND monero_c_pq_oqs_unit_tests)
endif()

add_executable(monero_c_cpp_unit_tests monero_c_cpp_unit_tests.cpp)
target_link_libraries(monero_c_cpp_unit_tests PRIVATE monero_c monero_c_test_common)
target_include_directories(monero_c_cpp_unit_tests PRIVATE "${MONERO_PROJECT}/external/rapidjson/include")

add_test(NAME monero_c_utils_unit_tests COMMAND monero_c_utils_unit_tests)
add_test(NAME monero_c_static_unit_tests COMMAND monero_c_static_unit_tests)
add_test(NAME monero_c_daemon_unit_tests COMMAND monero_c_daemon_unit_tests)
add_test(NAME monero_c_wallet_unit_tests COMMAND monero_c_wallet_unit_tests)
add_test(NAME monero_c_wallet_keys_unit_tests COMMAND monero_c_wallet_keys_unit_tests)
add_test(NAME monero_c_wallet_offline_unit_tests COMMAND monero_c_wallet_offline_unit_tests)
add_test(NAME monero_c_wallet_multisig_unit_tests COMMAND monero_c_wallet_multisig_unit_tests)
add_test(NAME monero_c_rpc_connection_unit_tests COMMAND monero_c_rpc_connection_unit_tests)
add_test(NAME monero_c_abi_unit_tests COMMAND monero_c_abi_unit_tests)
add_test(NAME monero_c_arguments_unit_tests COMMAND monero_c_arguments_unit_tests)
add_test(NAME monero_c_fuzz_unit_tests COMMAND monero_c_fuzz_unit_tests)
add_test(NAME monero_c_threads_unit_tests COMMAND monero_c_threads_unit_tests)
add_test(NAME monero_c_pq_unit_tests COMMAND monero_c_pq_unit_tests)
add_test(NAME monero_c_pq_registry_unit_tests COMMAND monero_c_pq_registry_unit_tests)
add_test(NAME monero_c_pq_dudect_unit_tests COMMAND monero_c_pq_dudect_unit_tests)
add_test(NAME monero_c_pq_fuzz_unit_tests COMMAND monero_c_pq_fuzz_unit_tests)
add_test(NAME monero_c_pq_cpp_unit_tests COMMAND monero_c_pq_cpp_unit_tests)

# the hqc leg of the four-way combiner: the vendored static liboqs 0.16.0 (the round-4
# shapes), the anchored known answer read from the corpus file, the round trip, the
# wrong-ciphertext path
if(OQS_LIBRARY AND OQS_INCLUDE_DIR)
add_executable(monero_c_pq_hqc_unit_tests monero_c_pq_hqc_unit_tests.cpp)
target_link_libraries(monero_c_pq_hqc_unit_tests PRIVATE monero_c_test_common
    "$<$<BOOL:${OQS_LIBRARY}>:${CMAKE_SOURCE_DIR}/src/utils/liboqs/lib/liboqs.a>" OpenSSL::Crypto)
target_include_directories(monero_c_pq_hqc_unit_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/src/utils/liboqs/include ${CMAKE_SOURCE_DIR}/src)
target_compile_definitions(monero_c_pq_hqc_unit_tests PRIVATE
    MONERO_PQ_VECTORS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/../../../../pq-conformance/vectors")
add_test(NAME monero_c_pq_hqc_unit_tests COMMAND monero_c_pq_hqc_unit_tests)
endif()

if(OQS_LIBRARY AND OQS_INCLUDE_DIR)
# the four-way combiner's seal and open, the c lane's own quad entry
add_executable(monero_c_pq_quad_unit_tests monero_c_pq_quad_unit_tests.cpp)
target_link_libraries(monero_c_pq_quad_unit_tests PRIVATE monero_c-static monero_c_test_common
    "$<$<BOOL:${OQS_LIBRARY}>:${CMAKE_SOURCE_DIR}/src/utils/liboqs/lib/liboqs.a>" OpenSSL::Crypto)
target_include_directories(monero_c_pq_quad_unit_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/src/utils/liboqs/include ${CMAKE_SOURCE_DIR}/src)
add_test(NAME monero_c_pq_quad_unit_tests COMMAND monero_c_pq_quad_unit_tests)
endif()

# the second slh-dsa verification: the attestation vectors through the vendored liboqs-sig
# static. it runs where that static exists (the local trees and the ci legs that build it in
# place); the platforms without it skip the second verification, whose first one still runs
if(EXISTS ${CMAKE_SOURCE_DIR}/src/utils/liboqs-sig/lib/liboqs.a)
add_executable(monero_c_pq_slhdsa_unit_tests monero_c_pq_slhdsa_unit_tests.c)
target_link_libraries(monero_c_pq_slhdsa_unit_tests PRIVATE monero_c_test_common OpenSSL::Crypto
    ${CMAKE_SOURCE_DIR}/src/utils/liboqs-sig/lib/liboqs.a)
target_include_directories(monero_c_pq_slhdsa_unit_tests PRIVATE
    ${CMAKE_SOURCE_DIR}/src/utils/liboqs-sig/include ${CMAKE_SOURCE_DIR}/src)
target_compile_definitions(monero_c_pq_slhdsa_unit_tests PRIVATE
    MONERO_PQ_VECTORS_DIR_BAKED="${CMAKE_CURRENT_SOURCE_DIR}/../../../../pq-conformance/vectors")
add_test(NAME monero_c_pq_slhdsa_unit_tests COMMAND monero_c_pq_slhdsa_unit_tests)
endif()
add_test(NAME monero_c_pq_kat_unit_tests COMMAND monero_c_pq_kat_unit_tests)
add_test(NAME monero_c_cpp_unit_tests COMMAND monero_c_cpp_unit_tests)
