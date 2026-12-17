cmake_minimum_required(VERSION 3.20)
project(monero_c LANGUAGES CXX C)

# liboqs: the fifth implementation family's library (the approved plan's move one)
# the hqc leg of the four-way combiner: liboqs where it exists, the graceful gate where it
# does not (the windows runners have no liboqs; the other entries build everywhere, pqclean
# is vendored). the vendored static is the local developer's first candidate; the ci builds
# the pinned 0.16.0 tarball and installs it to /usr/local, which the default search finds
find_library(OQS_LIBRARY oqs HINTS ${CMAKE_SOURCE_DIR}/src/utils/liboqs/lib /opt/homebrew/lib)
find_path(OQS_INCLUDE_DIR oqs/kem.h HINTS ${CMAKE_SOURCE_DIR}/src/utils/liboqs/include /opt/homebrew/include)
if(OQS_LIBRARY AND OQS_INCLUDE_DIR)
  message(STATUS "the hqc leg: liboqs at ${OQS_LIBRARY}")
else()
  message(STATUS "the hqc leg: liboqs not found — the four-way combiner answers the uniform failure on this platform")
  add_compile_definitions(MONERO_C_PQ_NO_HQC)
endif()

if (NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
add_definitions(-DBOOST_UUID_DISABLE_ALIGNMENT) # match monero-project/monero-cpp so shared struct layouts agree

option(BUILD_TESTS "Build monero-c tests" OFF)
option(ENABLE_COVERAGE "Enable coverage" OFF)

if (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR ANDROID)
  include(CheckCCompilerFlag)
  include(CheckCXXCompilerFlag)

  foreach(flag IN ITEMS -fstack-protector-strong -fstack-clash-protection)
    string(MAKE_C_IDENTIFIER "${flag}" flag_id)
    set(c_flag_supported "MONERO_C_C_${flag_id}")
    set(cxx_flag_supported "MONERO_C_CXX_${flag_id}")
    check_c_compiler_flag("${flag}" "${c_flag_supported}")
    check_cxx_compiler_flag("${flag}" "${cxx_flag_supported}")
    if (${c_flag_supported} AND ${cxx_flag_supported})
      add_compile_options("${flag}")
    endif()
  endforeach()

  add_compile_options("$<$<COMPILE_LANGUAGE:CXX>:-D_GLIBCXX_ASSERTIONS>")
  add_compile_definitions("$<$<OR:$<CONFIG:Release>,$<CONFIG:RelWithDebInfo>,$<CONFIG:MinSizeRel>>:_FORTIFY_SOURCE=2>")

  if (CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$" OR CMAKE_ANDROID_ARCH_ABI STREQUAL "x86_64")
    check_c_compiler_flag(-fcf-protection=full MONERO_C_C_FCF_PROTECTION)
    check_cxx_compiler_flag(-fcf-protection=full MONERO_C_CXX_FCF_PROTECTION)
    if (MONERO_C_C_FCF_PROTECTION AND MONERO_C_CXX_FCF_PROTECTION)
      add_compile_options(-fcf-protection=full)
    endif()
  endif()
elseif (MINGW)
  # the gcc of MSYS2 doesn't turn the stack protector on, so none of the functions of monero-c had a canary on Windows, where the libraries of
  # monero-project, Boost and MSYS2 do. The runtime of mingw-w64 has __stack_chk_fail and the guard. tests/c/abi/check_pe_hardening.sh counts them
  include(CheckCCompilerFlag)
  include(CheckCXXCompilerFlag)
  check_c_compiler_flag(-fstack-protector-strong MONERO_C_C_FSTACK_PROTECTOR_STRONG)
  check_cxx_compiler_flag(-fstack-protector-strong MONERO_C_CXX_FSTACK_PROTECTOR_STRONG)
  if (MONERO_C_C_FSTACK_PROTECTOR_STRONG AND MONERO_C_CXX_FSTACK_PROTECTOR_STRONG)
    add_compile_options(-fstack-protector-strong)
  endif()
endif()

if (CMAKE_C_COMPILER_ID MATCHES "GNU|Clang" AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  add_compile_options(-Wall -Wextra)
endif()

if(ENABLE_COVERAGE)
  message(STATUS "Coverage enabled")
  add_compile_options(--coverage -O0 -g -fprofile-update=atomic)
  add_link_options(--coverage)
endif()

if (WIN32)
  set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR})
endif()

##############################################################################
# monero-cpp / monero-project
##############################################################################

set(MONERO_CPP "${CMAKE_SOURCE_DIR}/external/monero-cpp" CACHE PATH "monero-cpp source directory")
set(MONERO_CPP_BUILD "${MONERO_CPP}/build" CACHE PATH "monero-cpp build directory (holds libmonero-cpp.*)")
set(MONERO_PROJECT "${MONERO_CPP}/external/monero-project" CACHE PATH "monero-project source directory")
set(MONERO_PROJECT_SRC "${MONERO_PROJECT}/src")
set(MONERO_PROJECT_BUILD "${MONERO_PROJECT}/build/release" CACHE PATH "monero-project release build directory")

list(APPEND CMAKE_MODULE_PATH "${MONERO_PROJECT}/cmake")

add_library(monero-cpp STATIC IMPORTED)
set_target_properties(monero-cpp PROPERTIES IMPORTED_LOCATION
    ${MONERO_CPP_BUILD}/libmonero-cpp.a)

add_library(wallet STATIC IMPORTED)
set_target_properties(wallet PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/lib/libwallet.a)

# libwallet-crypto.a provides x86_64 asm for some wallet functions
if (EXISTS ${MONERO_PROJECT_BUILD}/src/crypto/wallet/libwallet-crypto.a)
  add_library(wallet_crypto_lib STATIC IMPORTED)
  set_target_properties(wallet_crypto_lib PROPERTIES IMPORTED_LOCATION
      ${MONERO_PROJECT_BUILD}/src/crypto/wallet/libwallet-crypto.a)
  set(wallet_crypto wallet_crypto_lib)
endif()

add_library(lmdb STATIC IMPORTED)
set_target_properties(lmdb PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/external/db_drivers/liblmdb/liblmdb.a)

add_library(epee STATIC IMPORTED)
set_target_properties(epee PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/contrib/epee/src/libepee.a)

add_library(rpc_base STATIC IMPORTED)
set_target_properties(rpc_base PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/rpc/librpc_base.a)

add_library(net STATIC IMPORTED)
set_target_properties(net PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/net/libnet.a)

add_library(hardforks STATIC IMPORTED)
set_target_properties(hardforks PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/hardforks/libhardforks.a)

add_library(easylogging STATIC IMPORTED)
set_target_properties(easylogging PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/external/easylogging++/libeasylogging.a)

add_library(cryptonote_core STATIC IMPORTED)
set_target_properties(cryptonote_core PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/cryptonote_core/libcryptonote_core.a)

add_library(cryptonote_protocol STATIC IMPORTED)
set_target_properties(cryptonote_protocol PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/cryptonote_protocol/libcryptonote_protocol.a)

add_library(cryptonote_basic STATIC IMPORTED)
set_target_properties(cryptonote_basic PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/cryptonote_basic/libcryptonote_basic.a)

add_library(cryptonote_format_utils_basic STATIC IMPORTED)
set_target_properties(cryptonote_format_utils_basic PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/cryptonote_basic/libcryptonote_format_utils_basic.a)

add_library(mnemonics STATIC IMPORTED)
set_target_properties(mnemonics PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/mnemonics/libmnemonics.a)

add_library(common STATIC IMPORTED)
set_target_properties(common PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/common/libcommon.a)

add_library(cncrypto STATIC IMPORTED)
set_target_properties(cncrypto PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/crypto/libcncrypto.a)

add_library(ringct STATIC IMPORTED)
set_target_properties(ringct PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/ringct/libringct.a)

add_library(ringct_basic STATIC IMPORTED)
set_target_properties(ringct_basic PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/ringct/libringct_basic.a)

add_library(blockchain_db STATIC IMPORTED)
set_target_properties(blockchain_db PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/blockchain_db/libblockchain_db.a)

add_library(blocks STATIC IMPORTED)
set_target_properties(blocks PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/blocks/libblocks.a)

add_library(checkpoints STATIC IMPORTED)
set_target_properties(checkpoints PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/checkpoints/libcheckpoints.a)

add_library(device STATIC IMPORTED)
set_target_properties(device PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/device/libdevice.a)

add_library(device_trezor STATIC IMPORTED)
set_target_properties(device_trezor PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/device_trezor/libdevice_trezor.a)

add_library(multisig STATIC IMPORTED)
set_target_properties(multisig PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/multisig/libmultisig.a)

add_library(version STATIC IMPORTED)
set_target_properties(version PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/src/libversion.a)

add_library(randomx STATIC IMPORTED)
set_target_properties(randomx PROPERTIES IMPORTED_LOCATION
    ${MONERO_PROJECT_BUILD}/external/randomx/librandomx.a)

##############################################################################
# monero-project's external dependencies
##############################################################################

option(MONERO_C_STATIC_DEPENDENCIES "Prefer static third-party dependencies other than libusb" OFF)

if (MONERO_C_STATIC_DEPENDENCIES)
  set(Boost_USE_STATIC_LIBS ON)
  set(OPENSSL_USE_STATIC_LIBS ON)
  set(Protobuf_USE_STATIC_LIBS ON)
  if (APPLE)
    set(CMAKE_FIND_LIBRARY_SUFFIXES .a .dylib .tbd)
  elseif (WIN32)
    set(CMAKE_FIND_LIBRARY_SUFFIXES .a .lib)
  else()
    set(CMAKE_FIND_LIBRARY_SUFFIXES .a)
  endif()
endif()

find_package(Threads REQUIRED)

# MSYS2's boost package ships regex only as a CMake config package, not a legacy-findable lib file.
if (NOT WIN32)
  set(Boost_NO_BOOST_CMAKE 1)
endif()
set(Boost_USE_MULTITHREADED ON)
set(BOOST_COMPONENTS chrono date_time filesystem locale program_options regex serialization thread)

set(BOOST_MIN_VER 1.62)
find_package(Boost ${BOOST_MIN_VER} QUIET REQUIRED)

# Boost System is header-only since 1.69
if (Boost_VERSION_STRING VERSION_LESS 1.69.0)
  list(APPEND BOOST_COMPONENTS system)
endif()

find_package(Boost ${BOOST_MIN_VER} QUIET REQUIRED COMPONENTS ${BOOST_COMPONENTS})

find_package(OpenSSL REQUIRED)
if (WIN32)
  list(APPEND OPENSSL_LIBRARIES ws2_32 crypt32 bcrypt)
elseif (MONERO_C_STATIC_DEPENDENCIES AND UNIX)
  list(APPEND OPENSSL_LIBRARIES ${CMAKE_DL_LIBS})
endif()

find_package(Unbound REQUIRED)

if (MONERO_C_STATIC_DEPENDENCIES)
  # static libunbound dependencies
  foreach(dependency expat event event_core nghttp2)
    string(TOUPPER "${dependency}" dependency_upper)
    find_library(${dependency_upper}_LIBRARY NAMES ${dependency}
      HINTS /opt/homebrew/opt/${dependency}/lib /usr/local/opt/${dependency}/lib)
    if (${dependency_upper}_LIBRARY)
      list(APPEND UNBOUND_LIBRARIES "${${dependency_upper}_LIBRARY}")
    endif()
  endforeach()
endif()

# Android builds monero-project without Trezor, the only user of libusb, hidapi and protobuf, and an app reaches USB devices
# through the API of Android
if (NOT ANDROID)
  if (MONERO_C_STATIC_DEPENDENCIES)
    set(MONERO_C_FIND_LIBRARY_SUFFIXES ${CMAKE_FIND_LIBRARY_SUFFIXES})
    if (WIN32)
      set(CMAKE_FIND_LIBRARY_SUFFIXES .dll.a .lib)
    elseif (APPLE)
      set(CMAKE_FIND_LIBRARY_SUFFIXES .dylib)
    else()
      set(CMAKE_FIND_LIBRARY_SUFFIXES .so)
    endif()
    find_library(MONERO_C_LIBUSB_SHARED_LIBRARY NAMES usb-1.0 libusb usb)
    set(CMAKE_FIND_LIBRARY_SUFFIXES ${MONERO_C_FIND_LIBRARY_SUFFIXES})
    if (NOT MONERO_C_LIBUSB_SHARED_LIBRARY OR
        NOT EXISTS "${MONERO_C_LIBUSB_SHARED_LIBRARY}")
      message(FATAL_ERROR "MONERO_C_STATIC_DEPENDENCIES requires a shared libusb library")
    endif()
    set(LibUSB_LIBRARIES ${MONERO_C_LIBUSB_SHARED_LIBRARY})
  else()
    find_library(usb_LIBRARY NAMES usb-1.0 libusb usb)
    if (usb_LIBRARY)
      set(LibUSB_LIBRARIES ${usb_LIBRARY})
    endif()
  endif()

  find_package(HIDAPI REQUIRED)

  # hidapi's macOS backend needs these directly (see monero-project's own CMakeLists.txt).
  if (APPLE)
    find_library(COREFOUNDATION_LIBRARY CoreFoundation REQUIRED)
    find_library(APPKIT_LIBRARY AppKit REQUIRED)
    find_library(IOKIT_LIBRARY IOKit REQUIRED)
    list(APPEND HIDAPI_LIBRARIES ${COREFOUNDATION_LIBRARY} ${APPKIT_LIBRARY} ${IOKIT_LIBRARY})
  endif()

  # hidapi's Windows backend needs setupapi.
  if (WIN32)
    list(APPEND HIDAPI_LIBRARIES setupapi)
  endif()
endif()

find_library(SODIUM_LIBRARY sodium REQUIRED)

if (NOT APPLE AND NOT ANDROID)
  include(FindProtobuf)
  find_package(Protobuf)
endif()

##############################################################################
# monero_c library
##############################################################################

set(MONERO_C_SRC_FILES
    src/common/monero_c_common.cpp
    src/common/monero_c_rpc_connection.cpp
    src/utils/monero_c_utils.cpp
    src/utils/monero_c_pq.cpp
    src/daemon/monero_c_daemon.cpp
    src/wallet/monero_c_wallet.cpp
    # the vendored PQClean ML-KEM-768 of FIPS 203, pinned at the commit that the README of the
    # vendored tree names, which the post-quantum half of the hybrid envelope uses; the openssl
    # that monero-cpp already links carries the classical half and the derivation
    src/utils/pqclean/ml-kem-768/cbd.c
    src/utils/pqclean/ml-kem-768/indcpa.c
    src/utils/pqclean/ml-kem-768/kem.c
    src/utils/pqclean/ml-kem-768/ntt.c
    src/utils/pqclean/ml-kem-768/poly.c
    src/utils/pqclean/ml-kem-768/polyvec.c
    src/utils/pqclean/ml-kem-768/reduce.c
    src/utils/pqclean/ml-kem-768/symmetric-shake.c
    src/utils/pqclean/ml-kem-768/verify.c
    src/utils/pqclean/common/fips202.c
    src/utils/pqclean/common/randombytes.c
    # the vendored PQClean ML-DSA-65 and ML-KEM-1024 of the same pinned commit, which the
    # second and third registry entries add: the hybrid signature and the three-way combiner
    src/utils/pqclean/ml-dsa-65/ntt.c
    src/utils/pqclean/ml-dsa-65/packing.c
    src/utils/pqclean/ml-dsa-65/poly.c
    src/utils/pqclean/ml-dsa-65/polyvec.c
    src/utils/pqclean/ml-dsa-65/reduce.c
    src/utils/pqclean/ml-dsa-65/rounding.c
    src/utils/pqclean/ml-dsa-65/sign.c
    src/utils/pqclean/ml-dsa-65/symmetric-shake.c
    src/utils/pqclean/ml-kem-1024/cbd.c
    src/utils/pqclean/ml-kem-1024/indcpa.c
    src/utils/pqclean/ml-kem-1024/kem.c
    src/utils/pqclean/ml-kem-1024/ntt.c
    src/utils/pqclean/ml-kem-1024/poly.c
    src/utils/pqclean/ml-kem-1024/polyvec.c
    src/utils/pqclean/ml-kem-1024/reduce.c
    src/utils/pqclean/ml-kem-1024/symmetric-shake.c
    src/utils/pqclean/ml-kem-1024/verify.c
)

# compile once, build both shared and static from the objects (same as monero-cpp's own CMakeLists.txt)
add_library(monero_c-obj OBJECT ${MONERO_C_SRC_FILES})
# hide internal helpers: only MONERO_EXPORT functions are exported from these objects
set_target_properties(monero_c-obj PROPERTIES POSITION_INDEPENDENT_CODE ON
    CXX_VISIBILITY_PRESET hidden C_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
target_compile_definitions(monero_c-obj PRIVATE MONERO_C_BUILD)
if(OQS_LIBRARY AND OQS_INCLUDE_DIR)
  target_include_directories(monero_c-obj PRIVATE ${OQS_INCLUDE_DIR})
endif()

target_include_directories(monero_c-obj
    PUBLIC
      ${CMAKE_CURRENT_SOURCE_DIR}/src
    PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR}/src/utils/pqclean/ml-kem-768
      ${CMAKE_CURRENT_SOURCE_DIR}/src/utils/pqclean/common
      "${MONERO_CPP}/src"
      "${MONERO_PROJECT}/contrib/epee/include"
      "${MONERO_PROJECT}/external"
      "${MONERO_PROJECT}/external/easylogging++"
      "${MONERO_PROJECT}/external/rapidjson/include"
      "${MONERO_PROJECT_SRC}"
      "${MONERO_PROJECT_SRC}/crypto"
      "${MONERO_PROJECT_SRC}/crypto/crypto_ops_builder/include"
      "${MONERO_CPP}/external/libsodium/include/sodium"
      ${Boost_INCLUDE_DIR}
      ${OPENSSL_INCLUDE_DIR}
      ${HIDAPI_INCLUDE_DIR}
      ${Protobuf_INCLUDE_DIR}
      ${UNBOUND_INCLUDE_DIR}
)

add_library(monero_c SHARED $<TARGET_OBJECTS:monero_c-obj>)
add_library(monero_c-static STATIC $<TARGET_OBJECTS:monero_c-obj>)
set_target_properties(monero_c-static PROPERTIES OUTPUT_NAME monero_c)
if (APPLE)
  set_target_properties(monero_c PROPERTIES BUILD_WITH_INSTALL_RPATH ON INSTALL_RPATH "@loader_path")
elseif (UNIX)
  set_target_properties(monero_c PROPERTIES BUILD_WITH_INSTALL_RPATH ON INSTALL_RPATH "$ORIGIN")
endif()

# $<TARGET_OBJECTS:...> doesn't propagate monero_c-obj's PUBLIC include dirs, so repeat them here.
target_include_directories(monero_c PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/src>)
target_include_directories(monero_c-static PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
# on Windows the headers declare the functions as imported from a DLL unless this is defined, and a program that links the static library
# would look for symbols that it does not have
target_compile_definitions(monero_c-static INTERFACE MONERO_C_STATIC)

set(MONERO_C_LINK_LIBS
    monero-cpp
    wallet
    rpc_base
    net
    lmdb
    easylogging
    cryptonote_core
    cryptonote_protocol
    cryptonote_basic
    cryptonote_format_utils_basic
    mnemonics
    ringct
    ringct_basic
    common
    blockchain_db
    blocks
    checkpoints
    device
    device_trezor
    multisig
    version
    cncrypto
    randomx
    epee
    hardforks
    ${wallet_crypto}

    Threads::Threads
    ${Boost_LIBRARIES}
    ${OPENSSL_LIBRARIES}
    ${Protobuf_LIBRARIES}
    ${SODIUM_LIBRARY}
    ${HIDAPI_LIBRARIES}
    ${LibUSB_LIBRARIES}
    ${UNBOUND_LIBRARIES}
)

target_link_libraries(monero_c PRIVATE ${MONERO_C_LINK_LIBS}
    "$<$<BOOL:${OQS_LIBRARY}>:${OQS_LIBRARY}>"
    # the static liboqs calls the openssl of its build: it links after it, so the crypto lands again on its right
    "$<$<BOOL:${OQS_LIBRARY}>:OpenSSL::Crypto>")
target_link_libraries(monero_c-static PRIVATE ${MONERO_C_LINK_LIBS})

if (WIN32)
  target_link_libraries(monero_c PRIVATE ws2_32 iphlpapi)
  target_link_libraries(monero_c-static PRIVATE ws2_32 iphlpapi)
  target_link_options(monero_c PRIVATE "-Wl,-Bstatic,--whole-archive" -lwinpthread "-Wl,--no-whole-archive,-Bdynamic")
  target_link_options(monero_c PRIVATE -static-libstdc++ -static-libgcc)
endif()

# monero-project's ge25519 asm lacks .note.GNU-stack. Keep the stack non-executable (GNU ld/lld only)
if (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR ANDROID)
  target_link_options(monero_c PRIVATE -Wl,-z,noexecstack)
  # export only the C ABI, not the symbols of the static archives (monero-project, boost, OpenSSL)
  target_link_options(monero_c PRIVATE -Wl,--exclude-libs,ALL)
  # bind every symbol at load time, so the GOT is read-only after it (full RELRO)
  target_link_options(monero_c PRIVATE -Wl,-z,relro,-z,now)
  # fail the link, not the load, if the static archives of the closure are incomplete
  target_link_options(monero_c PRIVATE -Wl,--no-undefined)
  # the static lib has no link step, so its consumers must get the flag
  target_link_options(monero_c-static INTERFACE -Wl,-z,noexecstack)
endif()

if (ANDROID)
  # devices with 16 KB pages, which Google Play requires of apps that target Android 15, map only a library that is aligned to them.
  # The NDK before r28 aligns to 4 KB unless it is told to
  target_link_options(monero_c PRIVATE -Wl,-z,max-page-size=16384)
endif()

set(MONERO_C_SYMBOLS ${CMAKE_CURRENT_SOURCE_DIR}/tests/c/abi/monero_c.symbols)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${MONERO_C_SYMBOLS})
file(STRINGS ${MONERO_C_SYMBOLS} monero_c_exports)

if (CMAKE_SYSTEM_NAME STREQUAL "Linux" OR ANDROID)
  set(MONERO_C_VERSION_SCRIPT "${CMAKE_CURRENT_BINARY_DIR}/monero_c.exports.map")
  set(MONERO_C_VERSION_SCRIPT_CONTENT "{\n  global:\n    monero_*;\n  local:\n    *;\n};\n")
  file(GENERATE OUTPUT ${MONERO_C_VERSION_SCRIPT} CONTENT "${MONERO_C_VERSION_SCRIPT_CONTENT}")
  set_property(TARGET monero_c APPEND PROPERTY LINK_DEPENDS ${MONERO_C_VERSION_SCRIPT})
  target_link_options(monero_c PRIVATE "-Wl,--version-script=${MONERO_C_VERSION_SCRIPT}")
endif()

# export only the C ABI on macOS too, from the list that the tests check. C symbols start with an underscore there
if (APPLE)
  list(TRANSFORM monero_c_exports PREPEND "_")
  list(JOIN monero_c_exports "\n" monero_c_exports)
  set(MONERO_C_EXPORT_LIST ${CMAKE_CURRENT_BINARY_DIR}/exported_symbols.txt)
  file(GENERATE OUTPUT ${MONERO_C_EXPORT_LIST} CONTENT "${monero_c_exports}\n")
  set_property(TARGET monero_c APPEND PROPERTY LINK_DEPENDS ${MONERO_C_EXPORT_LIST})
  target_link_options(monero_c PRIVATE "-Wl,-exported_symbols_list,${MONERO_C_EXPORT_LIST}")
endif()

##############################################################################
# install and packages
##############################################################################

option(MONERO_C_INSTALL "Add the rules that install the library, its headers and the files of find_package() and pkg-config" ON)
if (MONERO_C_INSTALL)
  include(${CMAKE_CURRENT_SOURCE_DIR}/packaging/cmake/install.cmake)
endif()

##############################################################################
# tests
##############################################################################

if (BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests/c)
endif()
