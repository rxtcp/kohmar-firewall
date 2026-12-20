add_library(benchmark_contract STATIC contract.cpp inputs.cpp)
target_link_libraries(benchmark_contract PUBLIC Qt6::Core)

if(KOHMAR_BUILD_BENCHMARK)
    # Compile the same wire format without bringing the daemon runtime into the standalone agent.
    add_executable(benchmark_agent agent.cpp https.cpp websocket.cpp wire.cpp poll.cpp ../ADS/daemon/device_protocol.cpp)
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
    if(KOHMAR_BUILD_BENCHMARK)
        add_executable(benchmark_agent_pb agent.cpp https.cpp websocket.cpp proto_wire.cpp poll.cpp codec/protobuf.cpp
            ../ADS/daemon/device_protocol.cpp)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            target_sources(benchmark_agent_pb PRIVATE local_socket.cpp)
            target_compile_definitions(benchmark_agent_pb PRIVATE KOHMAR_UDS)
        endif()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64)$")
            add_library(benchmark_ipc_ring SHARED ipc_ring.cpp)
            set_target_properties(benchmark_ipc_ring PROPERTIES CXX_VISIBILITY_PRESET hidden
                LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
            target_link_libraries(benchmark_ipc_ring PRIVATE Threads::Threads)
            target_sources(benchmark_agent_pb PRIVATE mapped_link.cpp)
            target_compile_definitions(benchmark_agent_pb PRIVATE KOHMAR_MMAP)
            target_link_libraries(benchmark_agent_pb PRIVATE benchmark_ipc_ring)
        endif()
        protobuf_generate(TARGET benchmark_agent_pb LANGUAGE cpp APPEND_PATH
            PROTOS "${codec_contract}/messages.proto" "${codec_contract}/transport.proto")
        set_target_properties(benchmark_agent_pb PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
        target_compile_definitions(benchmark_agent_pb PRIVATE KOHMAR_WIRE_PROTO)
        target_include_directories(benchmark_agent_pb PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
        target_link_libraries(benchmark_agent_pb PRIVATE benchmark_contract Qt6::Core Qt6::Network
            Threads::Threads protobuf::libprotobuf)
    endif()
    add_executable(benchmark_codec_pb codec/main.cpp codec/protobuf.cpp codec/measure.cpp)
    protobuf_generate(TARGET benchmark_codec_pb LANGUAGE cpp APPEND_PATH
        PROTOS "${codec_contract}/messages.proto")
    set_target_properties(benchmark_codec_pb PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
    target_include_directories(benchmark_codec_pb PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(benchmark_codec_pb PRIVATE benchmark_contract protobuf::libprotobuf)
endif()

option(KOHMAR_BUILD_GRPC "Enable the optional gRPC benchmark agent" OFF)
if(KOHMAR_BUILD_GRPC)
    if(NOT KOHMAR_BUILD_BENCHMARK OR NOT KOHMAR_BUILD_PROTOBUF)
        message(FATAL_ERROR "gRPC requires the benchmark and Protobuf targets")
    endif()
    find_package(gRPC 1.78.0 EXACT CONFIG REQUIRED)
    add_executable(benchmark_agent_grpc agent.cpp grpc.cpp proto_wire.cpp poll.cpp codec/protobuf.cpp
        ../ADS/daemon/device_protocol.cpp)
    protobuf_generate(TARGET benchmark_agent_grpc LANGUAGE cpp APPEND_PATH
        PROTOS "${codec_contract}/messages.proto" "${codec_contract}/transport.proto" "${codec_contract}/service.proto")
    protobuf_generate(TARGET benchmark_agent_grpc LANGUAGE grpc APPEND_PATH
        PROTOS "${codec_contract}/service.proto" GENERATE_EXTENSIONS .grpc.pb.h .grpc.pb.cc
        PLUGIN "protoc-gen-grpc=$<TARGET_FILE:gRPC::grpc_cpp_plugin>")
    set_target_properties(benchmark_agent_grpc PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
    target_compile_definitions(benchmark_agent_grpc PRIVATE KOHMAR_WIRE_PROTO KOHMAR_GRPC)
    # Agents run with an empty library search environment. Include transitive SDK dependencies.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_options(benchmark_agent_grpc PRIVATE "LINKER:--disable-new-dtags")
    endif()
    target_include_directories(benchmark_agent_grpc PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(benchmark_agent_grpc PRIVATE benchmark_contract Qt6::Core Qt6::Network
        Threads::Threads protobuf::libprotobuf gRPC::grpc++)
endif()

option(KOHMAR_BUILD_NATIVE "Enable the optional JNI and FFM benchmark library" OFF)
if(KOHMAR_BUILD_NATIVE)
    if(NOT KOHMAR_BUILD_BENCHMARK OR NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "Native benchmark calls require the Linux benchmark agent build")
    endif()
    find_package(JNI REQUIRED COMPONENTS JVM)
    add_library(benchmark_native SHARED native/call.cpp native/jni.cpp)
    target_include_directories(benchmark_native PRIVATE ${JNI_INCLUDE_DIRS})
    set_target_properties(benchmark_native PROPERTIES CXX_VISIBILITY_PRESET hidden
        LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
    if(BUILD_TESTING)
        foreach(fixture IN ITEMS wrong_abi crash_fixture)
            add_library(benchmark_native_${fixture} SHARED native/call.cpp native/jni.cpp)
            target_include_directories(benchmark_native_${fixture} PRIVATE ${JNI_INCLUDE_DIRS})
            string(TOUPPER "${fixture}" marker)
            target_compile_definitions(benchmark_native_${fixture} PRIVATE KOHMAR_CALL_${marker})
            set_target_properties(benchmark_native_${fixture} PROPERTIES CXX_VISIBILITY_PRESET hidden
                LIBRARY_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
        endforeach()
    endif()
endif()
