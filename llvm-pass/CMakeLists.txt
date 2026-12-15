cmake_minimum_required(VERSION 3.20)
project(bsan)

if(NOT LLVM_CONFIG_PATH)
  message(FATAL_ERROR "LLVM_CONFIG_PATH must be set`")
endif()

execute_process(
    COMMAND ${LLVM_CONFIG_PATH} --cxxflags
    OUTPUT_VARIABLE LLVM_CXXFLAGS
    RESULT_VARIABLE LLVM_CONFIG_RESULT
    ERROR_VARIABLE LLVM_CONFIG_ERROR
    OUTPUT_STRIP_TRAILING_WHITESPACE
)
if(NOT LLVM_CONFIG_RESULT EQUAL 0)
  message(FATAL_ERROR "`${LLVM_CONFIG} --cxxflags` failed (${LLVM_CONFIG_RESULT}): ${LLVM_CONFIG_ERROR}")
endif()
separate_arguments(LLVM_CXXFLAGS UNIX_COMMAND "${LLVM_CXXFLAGS}")

execute_process(
    COMMAND ${LLVM_CONFIG_PATH} --version
    OUTPUT_VARIABLE LLVM_VERSION
    RESULT_VARIABLE LLVM_CONFIG_RESULT
    ERROR_VARIABLE LLVM_CONFIG_ERROR
    OUTPUT_STRIP_TRAILING_WHITESPACE
)
if(NOT LLVM_CONFIG_RESULT EQUAL 0)
  message(FATAL_ERROR "`${LLVM_CONFIG_PATH} --version` failed (${LLVM_CONFIG_RESULT}): ${LLVM_CONFIG_ERROR}")
endif()
string(REGEX MATCH "^[0-9]+" LLVM_VERSION_MAJOR "${LLVM_VERSION}")
if(NOT LLVM_VERSION_MAJOR)
  message(FATAL_ERROR "Unable to parse the LLVM major version from `${LLVM_VERSION}`")
endif()

set(BSAN_SOURCES
  BorrowSanitizer.cpp
  BorrowSanitizerPass.cpp
  Retag.cpp
  InstrumentationPlan.cpp
)

set(BSAN_HEADERS
  BorrowSanitizerPass.h
  InstrumentationPlan.h
  Retag.h
)

set(BSAN_SOURCE_DIR ${CMAKE_CURRENT_LIST_DIR})
list(TRANSFORM BSAN_SOURCES PREPEND "${BSAN_SOURCE_DIR}/")
list(TRANSFORM BSAN_HEADERS PREPEND "${BSAN_SOURCE_DIR}/")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_library(borsan_plugin SHARED ${BSAN_SOURCES} ${BSAN_HEADERS})

target_include_directories(borsan_plugin PRIVATE ${BSAN_SOURCE_DIR})
target_compile_options(borsan_plugin PRIVATE ${LLVM_CXXFLAGS})
set_target_properties(borsan_plugin PROPERTIES OUTPUT_NAME "borsan-plugin-${LLVM_VERSION_MAJOR}")

install(TARGETS borsan_plugin LIBRARY DESTINATION lib)

find_program(BSAN_CLANG_FORMAT NAMES clang-format)
if(BSAN_CLANG_FORMAT)
  add_custom_target(clang-format
    COMMAND ${BSAN_CLANG_FORMAT} -i --style=file ${BSAN_SOURCES} ${BSAN_HEADERS}
    WORKING_DIRECTORY ${BSAN_SOURCE_DIR}
    VERBATIM
  )
  add_custom_target(clang-format-check
    COMMAND ${BSAN_CLANG_FORMAT} --dry-run --Werror --style=file ${BSAN_SOURCES} ${BSAN_HEADERS}
    WORKING_DIRECTORY ${BSAN_SOURCE_DIR}
    VERBATIM
  )
endif()

find_program(BSAN_CLANG_TIDY NAMES clang-tidy)
if(BSAN_CLANG_TIDY)
  add_custom_target(clang-tidy
    COMMAND ${BSAN_CLANG_TIDY} -p ${CMAKE_BINARY_DIR} --quiet --warnings-as-errors=* ${BSAN_SOURCES}
    WORKING_DIRECTORY ${BSAN_SOURCE_DIR}
    VERBATIM
  )
endif()
