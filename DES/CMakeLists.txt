cmake_minimum_required(VERSION 3.16)
project(CryptoKP_1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)
add_executable(DES_kp src/main.cpp)
target_link_libraries(DES_kp PRIVATE Threads::Threads)

add_executable(DES_tests tests/tests.cpp)
target_link_libraries(DES_tests PRIVATE Threads::Threads)
enable_testing()
add_test(NAME DES_tests COMMAND DES_tests)
set_tests_properties(DES_tests PROPERTIES WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
