cmake_minimum_required(VERSION 3.14)
project(AuthDemo LANGUAGES CXX)

# Require C++17
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Enable warnings
if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra -O2)
endif()

# Find OpenSSL
find_package(OpenSSL REQUIRED)

# Collect sources
file(GLOB SRC_FILES
    "${PROJECT_SOURCE_DIR}/_cpp/*.cpp"
    "${PROJECT_SOURCE_DIR}/src/*.cpp"
)

# Add executable
add_executable(auth_demo ${SRC_FILES})

# Include headers
target_include_directories(auth_demo PRIVATE
    ${PROJECT_SOURCE_DIR}/include
)

# Link OpenSSL
target_link_libraries(auth_demo PRIVATE OpenSSL::SSL OpenSSL::Crypto)
