cmake_minimum_required(VERSION 3.16)
project(yuscan CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

find_package(nlohmann_json 3.2.0 REQUIRED)
find_package(pugixml REQUIRED)
find_package(Threads REQUIRED)

add_executable(yuscan
    src/main.cpp
    src/options.cpp
    src/process_runner.cpp
    src/ports_module.cpp
    src/vuln_module.cpp
    src/content_module.cpp
    src/aggregator.cpp
    src/scan_timer.cpp
    src/batch.cpp
)

target_include_directories(yuscan PRIVATE include)
target_link_libraries(yuscan PRIVATE
    nlohmann_json::nlohmann_json
    pugixml
    Threads::Threads
)

target_compile_options(yuscan PRIVATE -Wall -Wextra)
