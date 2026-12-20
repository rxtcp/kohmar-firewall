add_library(benchmark_contract STATIC contract.cpp inputs.cpp)
target_link_libraries(benchmark_contract PUBLIC Qt6::Core)

if(KOHMAR_BUILD_BENCHMARK)
    # Compile the same wire format without bringing the daemon runtime into the standalone agent.
    add_executable(benchmark_agent agent.cpp https.cpp poll.cpp ../ADS/daemon/device_protocol.cpp)
    set_target_properties(benchmark_agent PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
    target_link_libraries(benchmark_agent PRIVATE benchmark_contract Qt6::Core Qt6::Network Threads::Threads)
endif()

if(KOHMAR_BUILD_CODECS)
    find_path(RAPIDJSON_INCLUDE_DIR rapidjson/document.h REQUIRED)
    add_executable(benchmark_codec codec/main.cpp codec/json.cpp codec/measure.cpp)
    set_target_properties(benchmark_codec PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
    target_include_directories(benchmark_codec SYSTEM PRIVATE "${RAPIDJSON_INCLUDE_DIR}")
    target_link_libraries(benchmark_codec PRIVATE benchmark_contract)
endif()

if(KOHMAR_BUILD_PROTOBUF)
    find_package(Protobuf 33.5.0 EXACT CONFIG REQUIRED)
    set(codec_contract "${KOHMAR_SOURCE_DIR}/contracts/benchmark/v1/codec")
    add_executable(benchmark_codec_pb codec/main.cpp codec/protobuf.cpp codec/measure.cpp)
    protobuf_generate(TARGET benchmark_codec_pb LANGUAGE cpp APPEND_PATH
        PROTOS "${codec_contract}/messages.proto")
    set_target_properties(benchmark_codec_pb PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
    target_include_directories(benchmark_codec_pb PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(benchmark_codec_pb PRIVATE benchmark_contract protobuf::libprotobuf)
endif()
