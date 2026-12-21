cmake_minimum_required(VERSION 3.16)
project(pasta_transciphering LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(OpenFHE CONFIG REQUIRED)
find_package(OpenMP REQUIRED)

set(CMAKE_BUILD_RPATH "$ORIGIN/../../../third_party/openfhe/lib;${OpenFHE_LIBDIR}")
set(CMAKE_INSTALL_RPATH "$ORIGIN/../../../third_party/openfhe/lib")

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
include_directories(SYSTEM
  ${OpenFHE_INCLUDE}
  ${OpenFHE_INCLUDE}/third-party/include
  ${OpenFHE_INCLUDE}/core
  ${OpenFHE_INCLUDE}/pke
  ${OpenFHE_INCLUDE}/binfhe
)

link_directories(${OpenFHE_LIBDIR})

set(PASTA_TARGETS
  client_preprocess
  client_key_generation
  client_encode_encrypt
  server_preprocess_dataset
  server_encrypted_pasta_decryption
  server_encrypted_compute
  client_decrypt_decode_pasta_decryption
  client_postprocess_pasta_decryption
  client_decrypt_decode
  client_postprocess
)

foreach(target ${PASTA_TARGETS})
  add_executable(${target} src/${target}.cpp)
  target_compile_options(${target} PRIVATE -Wall -Wextra -Wno-parentheses)
  target_link_libraries(${target} PRIVATE ${OpenFHE_SHARED_LIBRARIES} OpenMP::OpenMP_CXX)
endforeach()

enable_testing()
add_executable(test_pasta tests/test_pasta.cpp)
target_compile_options(test_pasta PRIVATE -Wall -Wextra -Wno-parentheses)
target_link_libraries(test_pasta PRIVATE ${OpenFHE_SHARED_LIBRARIES} OpenMP::OpenMP_CXX)
add_test(NAME pasta_unit_tests COMMAND test_pasta)
add_test(
  NAME pasta_cli_integration
  COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli_e2e.sh
          $<TARGET_FILE_DIR:client_preprocess>
          ${CMAKE_CURRENT_SOURCE_DIR}/../..
)
