find_package(Qt6 REQUIRED COMPONENTS Test)
find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)

get_filename_component(REPOSITORY "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
option(KOHMAR_TSAN_QTTEST_GDB "Use GDB for the Qt Test fixtures under ThreadSanitizer" OFF)
if(KOHMAR_TSAN_QTTEST_GDB)
    find_program(KOHMAR_GDB gdb REQUIRED)
endif()

function(add_characterization_test name)
    add_executable(${name} ${ARGN})
    target_include_directories(${name} PRIVATE "${REPOSITORY}")
    target_link_libraries(${name} PRIVATE Qt6::Test)
    if(KOHMAR_TSAN_QTTEST_GDB AND name MATCHES "^test_(receiver(_capture|_tcp)?|device_link)$")
        # Qt Test skips its watchdog under a debugger. CTest still enforces the fixture timeout.
        add_test(NAME ${name} COMMAND "${KOHMAR_GDB}" -q -nx -batch --return-child-result
            -iex "set debuginfod enabled off" -ex "set disable-randomization off" -ex run
            --args $<TARGET_FILE:${name}>)
    else()
        add_test(NAME ${name} COMMAND ${name})
    endif()
    set_tests_properties(${name} PROPERTIES
        TIMEOUT 20
    )
endfunction()

foreach(component IN ITEMS pst som common common_sockets packet_ring receiver receiver_capture receiver_tcp)
    add_characterization_test(test_${component} test_${component}.cpp)
endforeach()
target_link_libraries(test_pst PRIVATE pst_model pst_dot)
target_link_libraries(test_som PRIVATE som_model)
add_executable(detection_evaluation detection_evaluation.cpp)
target_include_directories(detection_evaluation PRIVATE "${REPOSITORY}")
target_link_libraries(detection_evaluation PRIVATE pst_model som_model)
add_test(NAME test_detection_evaluation COMMAND detection_evaluation)
set_tests_properties(test_detection_evaluation PROPERTIES TIMEOUT 30)
add_library(socket_test_support STATIC
    support/sockets/LowLevelSocket.cpp
    support/sockets/LowLevelSocket.h
    support/sockets/Semaphore.cpp
    support/sockets/Semaphore.h
    support/sockets/Signal.cpp
    support/sockets/Signal.h
    support/sockets/SocketSignal.cpp
    support/sockets/SocketSignal.h
    support/sockets/UnixLowLevelSocket.cpp
    support/sockets/UnixLowLevelSocket.h
    support/sockets/UnixSemaphore.cpp
    support/sockets/UnixSemaphore.h
)
target_link_libraries(socket_test_support PUBLIC Threads::Threads)
set_target_properties(socket_test_support PROPERTIES AUTOMOC OFF AUTOUIC OFF)
add_library(test_logging STATIC support/NullLogger.cpp)
target_link_libraries(test_logging PRIVATE ads_platform)
set_target_properties(test_logging PROPERTIES AUTOMOC OFF AUTOUIC OFF)

target_sources(test_common PRIVATE support/ConnectionTree.cpp support/Pool.cpp)
target_link_libraries(test_common PRIVATE socket_test_support test_logging ads_platform dns_resolution)
target_link_libraries(test_common_sockets PRIVATE socket_test_support)
target_link_libraries(test_receiver PRIVATE test_logging packet_capture Qt6::Network)
target_link_libraries(test_receiver_capture PRIVATE packet_capture)
target_link_libraries(test_receiver_tcp PRIVATE test_logging packet_capture Qt6::Network)

target_link_options(test_common PRIVATE -Wl,--wrap=getaddrinfo)
target_link_options(test_common_sockets PRIVATE -Wl,--wrap=bind,--wrap=sleep,--wrap=gethostbyname)
target_link_options(test_pst PRIVATE -Wl,--wrap=strlen,--wrap=_ZN7PstNode13subTreeHeightEv,--wrap=_ZN7PstNode7predictESt4spanIdLm18446744073709551615EE)
target_link_options(test_receiver_capture PRIVATE -Wl,--wrap=_ZN9StdThread5startESt8functionIFvvEE)

set_tests_properties(test_receiver test_receiver_tcp PROPERTIES TIMEOUT 45)
set_tests_properties(test_packet_ring test_receiver_capture PROPERTIES LABELS integration)

add_characterization_test(test_ads_paths test_ads_paths.cpp)
target_link_libraries(test_ads_paths PRIVATE ads_data_paths)

add_characterization_test(test_anomaly_processing test_anomaly_processing.cpp netlink_fixture.cpp)
target_link_libraries(test_anomaly_processing PRIVATE test_logging ads_runtime alert_reactions packet_capture netlink_transport Qt6::Network)
add_characterization_test(test_headless_client test_headless_client.cpp runtime_client_fixture.cpp netlink_fixture.cpp)
target_link_libraries(test_headless_client PRIVATE ads_runtime test_logging packet_capture sqlite_policy netlink_transport ads_data_paths Qt6::Network)
target_link_options(test_headless_client PRIVATE -Wl,--wrap=open)
add_characterization_test(test_device_link test_device_link.cpp runtime_client_fixture.cpp netlink_fixture.cpp)
target_link_libraries(test_device_link PRIVATE ads_device test_logging packet_capture netlink_transport)
target_link_options(test_device_link PRIVATE -Wl,--wrap=open)
target_compile_definitions(test_device_link PRIVATE KOHMAR_CONTRACTS="${REPOSITORY}/contracts")
if(TARGET ads_device_protobuf)
    target_compile_definitions(test_device_link PRIVATE KOHMAR_TEST_DEVICE_PROTOBUF)
endif()
set_tests_properties(test_device_link PROPERTIES LABELS integration TIMEOUT 30)
add_characterization_test(test_device_commands test_device_commands.cpp runtime_client_fixture.cpp netlink_fixture.cpp)
target_link_libraries(test_device_commands PRIVATE ads_device test_logging packet_capture netlink_transport
    policy_test_support sqlite_policy dns_resolution)
target_link_options(test_device_commands PRIVATE -Wl,--wrap=open,--wrap=_ZN11DnsResolver6lookupE7QStringi)
set_tests_properties(test_device_commands PROPERTIES LABELS integration TIMEOUT 60)
add_test(NAME test_device_exchange
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_device_exchange.py" $<TARGET_FILE:test_device_link>)
set_tests_properties(test_device_exchange PROPERTIES LABELS integration TIMEOUT 60)
add_characterization_test(test_ads_models test_ads_models.cpp)
target_link_libraries(test_ads_models PRIVATE ads_runtime packet_capture som_model test_logging)
target_compile_definitions(test_ads_models PRIVATE KOHMAR_SOURCE_DIR="${REPOSITORY}")
add_characterization_test(test_detection_context test_detection_context.cpp)
target_link_libraries(test_detection_context PRIVATE detection_application)
add_characterization_test(test_alert_history test_alert_history.cpp)
target_link_libraries(test_alert_history PRIVATE detection_domain)
add_characterization_test(test_policy_operations test_policy_operations.cpp netlink_fixture.cpp)
target_link_libraries(test_policy_operations PRIVATE ads_runtime sqlite_policy netlink_transport ads_data_paths Qt6::Network)
add_characterization_test(test_policy_context test_policy_context.cpp)
target_link_libraries(test_policy_context PRIVATE policy_application)
add_characterization_test(test_saved_policy test_saved_policy.cpp)
target_link_libraries(test_saved_policy PRIVATE policy_domain)
set_tests_properties(test_detection_context test_policy_context test_saved_policy test_alert_history
    PROPERTIES LABELS context)

add_library(policy_test_support OBJECT policy_fixture.cpp policy_fixture.h)
target_include_directories(policy_test_support PRIVATE "${REPOSITORY}")
target_compile_definitions(policy_test_support PRIVATE KOHMAR_SOURCE_DIR="${REPOSITORY}")
target_link_libraries(policy_test_support PRIVATE sqlite_policy dns_resolution Qt6::Sql
    Qt6::Network)
target_link_libraries(test_policy_operations PRIVATE policy_test_support dns_resolution)
target_link_options(test_policy_operations PRIVATE -Wl,--wrap=_ZN11DnsResolver6lookupE7QStringi)
set_tests_properties(test_policy_operations PROPERTIES LABELS integration)
foreach(component IN ITEMS sqlite_policy netlink_transport)
    add_characterization_test(test_${component} test_${component}.cpp netlink_fixture.cpp)
    target_link_libraries(test_${component} PRIVATE policy_test_support sqlite_policy dns_resolution netlink_transport Qt6::Sql
        Qt6::Network)
    target_link_options(test_${component} PRIVATE -Wl,--wrap=_ZN11DnsResolver6lookupE7QStringi)
    set_tests_properties(test_${component} PROPERTIES LABELS integration)
endforeach()
set(architecture_graph "${PROJECT_BINARY_DIR}/architecture-links.txt")
file(WRITE "${architecture_graph}" "")
foreach(target IN ITEMS policy_domain detection_domain policy_application detection_application
                        alert_reactions pst_model pst_dot pst_demo som_model ads_platform ads_data_paths dns_resolution
                        sqlite_policy netlink_transport packet_capture
                        ads_runtime ads_policy_messages ads_cli ADS ads_device ads_device_protobuf adsd som_demo
                        packet_replay ads_evaluation ads_eval)
    if(TARGET ${target})
        get_target_property(links ${target} LINK_LIBRARIES)
        get_target_property(interface ${target} INTERFACE_LINK_LIBRARIES)
        get_target_property(sources ${target} SOURCES)
        get_target_property(source_dir ${target} SOURCE_DIR)
        if(NOT links)
            set(links "")
        endif()
        if(NOT interface)
            set(interface "")
        endif()
        if(target STREQUAL "ads_device_protobuf")
            list(FILTER sources EXCLUDE REGEX "\\.pb\\.(cc|h)$")
        endif()
        list(TRANSFORM sources PREPEND "${source_dir}/")
        file(APPEND "${architecture_graph}" "${target}|${links}|${interface}|${sources}\n")
    endif()
endforeach()
add_test(NAME test_architecture
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/check_architecture.py"
        --graph "${architecture_graph}"
        --runtime-api "${REPOSITORY}/Runtime/application.h" "${REPOSITORY}/Runtime/compose.h")
set_tests_properties(test_architecture PROPERTIES TIMEOUT 10)
add_test(NAME test_architecture_rejections
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_architecture_rejections.py")
set_tests_properties(test_architecture_rejections PROPERTIES TIMEOUT 10)
set(netlink_targets test_anomaly_processing test_policy_operations test_headless_client test_device_link
    test_sqlite_policy test_netlink_transport test_device_commands)

get_target_property(ads_entry ADS SOURCES)
get_target_property(ads_source_dir ADS SOURCE_DIR)
add_executable(policy_cli_test_process "${ads_source_dir}/${ads_entry}" policy_cli_fixture.cpp netlink_fixture.cpp)
target_include_directories(policy_cli_test_process PRIVATE "${REPOSITORY}")
target_link_libraries(policy_cli_test_process PRIVATE ads_cli ads_data_paths netlink_transport
    Qt6::Network)
target_link_options(policy_cli_test_process PRIVATE -Wl,--wrap=main)
add_test(NAME test_policy_cli
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_policy_cli.py"
            $<TARGET_FILE:ADS> $<TARGET_FILE:policy_cli_test_process>)
set_tests_properties(test_policy_cli PROPERTIES LABELS integration TIMEOUT 20)
list(APPEND netlink_targets policy_cli_test_process)

foreach(target IN LISTS netlink_targets)
    target_link_options(${target} PRIVATE
        -Wl,--wrap=socket,--wrap=bind,--wrap=getsockname,--wrap=sendmsg,--wrap=recvmsg,--wrap=close,--wrap=setsockopt)
endforeach()

add_test(NAME test_cleanup_scope
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" clean)
add_test(NAME test_project_lifecycle
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_project_lifecycle.py")
set_tests_properties(test_project_lifecycle PROPERTIES LABELS integration TIMEOUT 45)
add_test(NAME test_lab_session
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_lab_session.py")
set_tests_properties(test_lab_session PROPERTIES LABELS integration TIMEOUT 90)
add_test(NAME test_adsd_startup
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_adsd.py" $<TARGET_FILE:adsd>)
add_test(NAME test_adsd_install
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_adsd.py" $<TARGET_FILE:adsd>
        --install "${CMAKE_COMMAND}" "${PROJECT_BINARY_DIR}" "${CMAKE_INSTALL_BINDIR}" "$<CONFIG>")
set_tests_properties(test_adsd_startup test_adsd_install PROPERTIES LABELS integration TIMEOUT 60)
option(KOHMAR_WEB_DOCKER_TESTS "Run the web packaging test with Docker Compose" OFF)
if(KOHMAR_WEB_DOCKER_TESTS)
    add_test(NAME test_web_docker
        COMMAND Python3::Interpreter "${REPOSITORY}/web/tests/test_docker.py")
    set_tests_properties(test_web_docker PROPERTIES LABELS "integration;packaging" TIMEOUT 1500)
endif()
add_test(NAME test_som_demo
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_som_demo.py" $<TARGET_FILE:som_demo>)
set_tests_properties(test_som_demo PROPERTIES LABELS integration TIMEOUT 30)
add_test(NAME test_cpp_analysis_gate
    COMMAND Python3::Interpreter -m unittest discover -s tests -p test_cpp_analysis_gate.py)
set_tests_properties(test_cpp_analysis_gate PROPERTIES WORKING_DIRECTORY "${REPOSITORY}" TIMEOUT 10)
add_test(NAME test_cxx_standard_gate
    COMMAND Python3::Interpreter -m unittest discover -s tests -p test_cxx_standard_gate.py)
set_tests_properties(test_cxx_standard_gate PROPERTIES WORKING_DIRECTORY "${REPOSITORY}" TIMEOUT 10)
add_test(NAME test_kernel_patch
    COMMAND Python3::Interpreter -m unittest discover -s tests -p test_kernel_patch.py)
set_tests_properties(test_kernel_patch PROPERTIES WORKING_DIRECTORY "${REPOSITORY}" TIMEOUT 10)
add_test(NAME test_coverage_diagnostics
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_coverage_diagnostics.py")

add_test(NAME test_pst_cli
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_pst_cli.py"
            $<TARGET_FILE:pst_demo>)
set_tests_properties(test_pst_cli PROPERTIES TIMEOUT 15)

include(DrvctlTest.cmake)

add_executable(capture_benchmark EXCLUDE_FROM_ALL capture_benchmark.cpp)
target_include_directories(capture_benchmark PRIVATE "${REPOSITORY}")
target_link_libraries(capture_benchmark PRIVATE test_logging packet_capture)

add_executable(receiver_ring_test test_receiver_ring.cpp)
target_include_directories(receiver_ring_test PRIVATE "${REPOSITORY}")
target_link_libraries(receiver_ring_test PRIVATE test_logging ads_runtime packet_capture netlink_transport Qt6::Network)
target_link_options(receiver_ring_test PRIVATE -Wl,--wrap=open,--wrap=mmap,--wrap=recvmsg)
foreach(mode IN ITEMS fixture overrun queue-pressure scorer-failure scorer-reads-settings incompatible missing recovery read-only stop-idle application application-idle)
    add_test(NAME test_receiver_ring_${mode} COMMAND receiver_ring_test "${mode}")
    set_tests_properties(test_receiver_ring_${mode} PROPERTIES
        LABELS integration
        TIMEOUT 10)
endforeach()

option(KOHMAR_NETFILTER_STAND "Register tests requiring a configured netfilter VM" OFF)
if(KOHMAR_NETFILTER_STAND)
    add_test(NAME test_netfilter_stand
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_netfilter_stand.py")
    add_test(NAME test_receiver_ring_stand COMMAND receiver_ring_test live)
    if(DEFINED KOHMAR_ADSD_VM_MODULE_DIR AND TARGET ads_drvctl)
        add_test(NAME test_adsd_vm
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_adsd_vm.py"
                    --bin-dir $<TARGET_FILE_DIR:adsd> --module-dir "${KOHMAR_ADSD_VM_MODULE_DIR}"
                    --launcher "${REPOSITORY}/tools/project_lifecycle.py")
        set_tests_properties(test_adsd_vm PROPERTIES LABELS kernel RUN_SERIAL TRUE TIMEOUT 90)
    endif()
    add_test(NAME test_capture_application_stand
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/netfilter_capture_benchmark.py"
                --application $<TARGET_FILE:receiver_ring_test> --repeat 2)
    set_tests_properties(test_capture_application_stand PROPERTIES
        LABELS kernel RUN_SERIAL TRUE TIMEOUT 150)
    set_tests_properties(test_netfilter_stand PROPERTIES LABELS kernel RUN_SERIAL TRUE TIMEOUT 120)
    set_tests_properties(test_receiver_ring_stand PROPERTIES
        LABELS "kernel;integration"
        RUN_SERIAL TRUE
        TIMEOUT 30)
endif()

if(KOHMAR_COVERAGE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_sources(test_common_sockets PRIVATE coverage_exit_fixture.cpp)
    target_link_options(test_common_sockets PRIVATE -Wl,--wrap=_Exit)
    get_property(test_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
    list(REMOVE_ITEM test_targets capture_benchmark)
    set(coverage_objects "")
    foreach(target IN ITEMS ADS adsd som_demo pst_demo ads_drvctl ads_eval)
        if(TARGET ${target})
            string(APPEND coverage_objects "$<TARGET_FILE:${target}>\n")
        endif()
    endforeach()
    foreach(target IN LISTS test_targets)
        get_target_property(kind "${target}" TYPE)
        if(kind STREQUAL "EXECUTABLE")
            string(APPEND coverage_objects "$<TARGET_FILE:${target}>\n")
        endif()
    endforeach()
    if(CMAKE_CONFIGURATION_TYPES)
        set(coverage_manifest "llvm-coverage-objects-$<CONFIG>.txt")
    else()
        set(coverage_manifest "llvm-coverage-objects.txt")
    endif()
    file(GENERATE OUTPUT "${CMAKE_BINARY_DIR}/${coverage_manifest}"
         CONTENT "${coverage_objects}")
    add_test(NAME test_coverage_manifest
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" coverage
                "${CMAKE_BINARY_DIR}" "$<CONFIG>" ${CMAKE_CONFIGURATION_TYPES})
endif()

if(TARGET ads_drvctl)
    add_test(NAME test_installed_products
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_installed_products.py"
                "${CMAKE_COMMAND}" "${PROJECT_BINARY_DIR}" "${CMAKE_INSTALL_BINDIR}"
                "${ads_install_data}" "$<CONFIG>")
    set_tests_properties(test_installed_products PROPERTIES
        LABELS "integration;packaging" TIMEOUT 45)
endif()

add_test(NAME test_firewall_live_stand
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_firewall_live_stand.py")
set_tests_properties(test_firewall_live_stand PROPERTIES LABELS integration TIMEOUT 30)

if(TARGET ads_eval)
    add_test(NAME test_ads_eval
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_ads_eval.py" $<TARGET_FILE:ads_eval>)
    add_test(NAME test_dataset_evaluation
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_dataset_evaluation.py" $<TARGET_FILE:ads_eval>)
    add_test(NAME test_dataset_research
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_dataset_research.py" $<TARGET_FILE:ads_eval>)
    set_tests_properties(test_dataset_research PROPERTIES LABELS integration TIMEOUT 120)
    add_executable(eval_parity_test test_eval_parity.cpp)
    target_include_directories(eval_parity_test PRIVATE "${REPOSITORY}")
    target_link_libraries(eval_parity_test PRIVATE ads_evaluation test_logging)
    add_test(NAME test_eval_parity COMMAND eval_parity_test)
    set_tests_properties(test_ads_eval test_eval_parity test_dataset_evaluation PROPERTIES LABELS integration TIMEOUT 90)
endif()

add_characterization_test(test_benchmark_contract test_benchmark_contract.cpp)
target_compile_definitions(test_benchmark_contract PRIVATE BENCHMARK_FIXTURES="${REPOSITORY}/contracts/benchmark/v1")
target_link_libraries(test_benchmark_contract PRIVATE benchmark_contract Qt6::Network)
add_test(NAME test_benchmark_recalculation
    COMMAND Python3::Interpreter "${REPOSITORY}/tools/check_interaction.py" "${REPOSITORY}/contracts/benchmark/v1/metrics")

if(KOHMAR_BUILD_BENCHMARK)
    add_test(NAME test_benchmark_agents
        COMMAND Python3::Interpreter "${REPOSITORY}/tests/test_interaction_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar")
    set_tests_properties(test_benchmark_agents PROPERTIES LABELS integration TIMEOUT 120)
    add_test(NAME test_benchmark_t01
        COMMAND Python3::Interpreter "${REPOSITORY}/tests/test_t01_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar")
    set_tests_properties(test_benchmark_t01 PROPERTIES LABELS integration TIMEOUT 600)
    add_test(NAME test_benchmark_transport
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar")
    set_tests_properties(test_benchmark_transport PROPERTIES LABELS integration TIMEOUT 600)
    add_test(NAME test_benchmark_long_poll
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T14)
    set_tests_properties(test_benchmark_long_poll PROPERTIES LABELS integration TIMEOUT 600)
    add_test(NAME test_benchmark_sse_rest
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T15)
    set_tests_properties(test_benchmark_sse_rest PROPERTIES LABELS integration TIMEOUT 600)
    add_test(NAME test_benchmark_wss
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T03)
    set_tests_properties(test_benchmark_wss PROPERTIES LABELS integration TIMEOUT 600)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_test(NAME test_benchmark_uds_json
            COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_local_transport.py"
            --adapter T12 --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar")
        set_tests_properties(test_benchmark_uds_json PROPERTIES LABELS integration TIMEOUT 600)
    endif()
endif()

if(KOHMAR_BUILD_CODECS)
    add_test(NAME test_benchmark_codec_json
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_benchmark_codecs.py"
        --cpp "$<TARGET_FILE:benchmark_codec>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --codec K01)
    set_tests_properties(test_benchmark_codec_json PROPERTIES LABELS integration TIMEOUT 300)
    add_test(NAME test_benchmark_codec_binary
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_benchmark_codecs.py"
        --cpp "$<TARGET_FILE:benchmark_codec_binary>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --codec K07)
    set_tests_properties(test_benchmark_codec_binary PROPERTIES LABELS integration TIMEOUT 300)
endif()

if(TARGET benchmark_codec_msgpack)
    add_test(NAME test_benchmark_codec_msgpack
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_benchmark_codecs.py"
        --cpp "$<TARGET_FILE:benchmark_codec_msgpack>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --codec K03)
    set_tests_properties(test_benchmark_codec_msgpack PROPERTIES LABELS integration TIMEOUT 300)
endif()

if(TARGET benchmark_codec_cbor)
    add_test(NAME test_benchmark_codec_cbor
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_benchmark_codecs.py"
        --cpp "$<TARGET_FILE:benchmark_codec_cbor>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --codec K04)
    set_tests_properties(test_benchmark_codec_cbor PROPERTIES LABELS integration TIMEOUT 300)
endif()

if(TARGET benchmark_codec_flatbuffers)
    add_test(NAME test_benchmark_codec_flatbuffers
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_benchmark_codecs.py"
        --cpp "$<TARGET_FILE:benchmark_codec_flatbuffers>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --codec K05)
    set_tests_properties(test_benchmark_codec_flatbuffers PROPERTIES LABELS integration TIMEOUT 300)
endif()

if(TARGET benchmark_codec_capnp)
    add_test(NAME test_benchmark_codec_capnp
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_benchmark_codecs.py"
        --cpp "$<TARGET_FILE:benchmark_codec_capnp>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --codec K06)
    set_tests_properties(test_benchmark_codec_capnp PROPERTIES LABELS integration TIMEOUT 300)
endif()

if(KOHMAR_BUILD_PROTOBUF)
    if(KOHMAR_BUILD_BENCHMARK)
        add_test(NAME test_benchmark_transport_protobuf
            COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
            --cpp "$<TARGET_FILE:benchmark_agent_pb>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T02)
        set_tests_properties(test_benchmark_transport_protobuf PROPERTIES LABELS integration TIMEOUT 600)
        add_test(NAME test_benchmark_wss_protobuf
            COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
            --cpp "$<TARGET_FILE:benchmark_agent_pb>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T04)
        set_tests_properties(test_benchmark_wss_protobuf PROPERTIES LABELS integration TIMEOUT 600)
        add_test(NAME test_benchmark_tcp_tls
            COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
            --cpp "$<TARGET_FILE:benchmark_agent_pb>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T16)
        set_tests_properties(test_benchmark_tcp_tls PROPERTIES LABELS integration TIMEOUT 600)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_test(NAME test_benchmark_uds
                COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_local_transport.py"
                --cpp "$<TARGET_FILE:benchmark_agent_pb>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar")
            set_tests_properties(test_benchmark_uds PROPERTIES LABELS integration TIMEOUT 600)
        endif()
        if(TARGET benchmark_ipc_ring)
            add_test(NAME test_benchmark_ipc_ring
                COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_ipc_ring.py" --library "$<TARGET_FILE:benchmark_ipc_ring>")
            add_test(NAME test_benchmark_mmap
                COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_local_transport.py"
                --adapter T07 --cpp "$<TARGET_FILE:benchmark_agent_pb>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar"
                LocalTransport.test_both_directions_confirm_all_messages_and_reject_changed_evidence
                LocalTransport.test_busy_path_preserves_existing_entry
                LocalTransport.test_cleanup_preserves_replaced_channel
                LocalTransport.test_cancel_while_agents_active_keeps_no_work_files)
            set_tests_properties(test_benchmark_ipc_ring test_benchmark_mmap PROPERTIES LABELS integration TIMEOUT 600)
        endif()
    endif()
    add_test(NAME test_benchmark_codec_protobuf
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_benchmark_codecs.py"
        --cpp "$<TARGET_FILE:benchmark_codec_pb>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --codec K02)
    set_tests_properties(test_benchmark_codec_protobuf PROPERTIES LABELS integration TIMEOUT 300)
endif()

if(KOHMAR_BUILD_GRPC)
    add_test(NAME test_benchmark_grpc
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent_grpc>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T05)
    set_tests_properties(test_benchmark_grpc PROPERTIES LABELS integration TIMEOUT 600)
    add_test(NAME test_benchmark_grpc_unary
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent_grpc>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T17)
    set_tests_properties(test_benchmark_grpc_unary PROPERTIES LABELS integration TIMEOUT 600)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        add_test(NAME test_benchmark_grpc_uds
            COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
            --cpp "$<TARGET_FILE:benchmark_agent_grpc>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T13)
        set_tests_properties(test_benchmark_grpc_uds PROPERTIES LABELS integration TIMEOUT 600)
    endif()
endif()

if(TARGET benchmark_agent_mqtt)
    find_program(MOSQUITTO_PUB_EXECUTABLE mosquitto_pub REQUIRED)
    get_filename_component(MOSQUITTO_CLIENT_DIR "${MOSQUITTO_PUB_EXECUTABLE}" DIRECTORY)
    add_test(NAME test_benchmark_mqtt
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_benchmark_mqtt.py"
        --cpp "$<TARGET_FILE:benchmark_agent_mqtt>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar"
        --clients "${MOSQUITTO_CLIENT_DIR}")
    set_tests_properties(test_benchmark_mqtt PROPERTIES LABELS integration TIMEOUT 600)
endif()

if(TARGET benchmark_agent_zmq)
    add_test(NAME test_benchmark_zmq
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent_zmq>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T18)
    set_tests_properties(test_benchmark_zmq PROPERTIES LABELS integration TIMEOUT 600)
endif()

if(TARGET benchmark_agent_rabbit)
    add_test(NAME test_benchmark_rabbit
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent_rabbit>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T20)
    set_tests_properties(test_benchmark_rabbit PROPERTIES LABELS integration TIMEOUT 600)
endif()

if(TARGET benchmark_agent_kafka)
    add_test(NAME test_benchmark_kafka
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent_kafka>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T21)
    set_tests_properties(test_benchmark_kafka PROPERTIES LABELS integration TIMEOUT 600)
endif()

if(TARGET benchmark_agent_nats)
    add_test(NAME test_benchmark_nats
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent_nats>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T22)
    set_tests_properties(test_benchmark_nats PROPERTIES LABELS integration TIMEOUT 600)
endif()

if(TARGET benchmark_agent_quic)
    add_test(NAME test_benchmark_quic
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_transport_agents.py"
        --cpp "$<TARGET_FILE:benchmark_agent_quic>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar" --adapter T19)
    set_tests_properties(test_benchmark_quic PROPERTIES LABELS integration TIMEOUT 600)
endif()

if(TARGET benchmark_agent)
    set(scenario_adapters T01 T03 T14 T15)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        list(APPEND scenario_adapters T12)
    endif()
    if(TARGET benchmark_agent_pb)
        list(APPEND scenario_adapters T02 T04 T16)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            list(APPEND scenario_adapters T06)
        endif()
    endif()
    if(TARGET benchmark_ipc_ring)
        list(APPEND scenario_adapters T07)
    endif()
    if(TARGET benchmark_agent_grpc)
        list(APPEND scenario_adapters T05 T17)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            list(APPEND scenario_adapters T13)
        endif()
    endif()
    if(TARGET benchmark_agent_mqtt)
        list(APPEND scenario_adapters T10)
    endif()
    if(TARGET benchmark_agent_zmq)
        list(APPEND scenario_adapters T18)
    endif()
    if(TARGET benchmark_agent_quic)
        list(APPEND scenario_adapters T19)
    endif()
    if(TARGET benchmark_agent_rabbit)
        list(APPEND scenario_adapters T20)
    endif()
    if(TARGET benchmark_agent_kafka)
        list(APPEND scenario_adapters T21)
    endif()
    if(TARGET benchmark_agent_nats)
        list(APPEND scenario_adapters T22)
    endif()
    set(scenario_checks
        endurance_pilot_rotates_verifies_and_recovers_within_budget
        scale_proves_separate_logical_devices_and_real_connection_group
        participant_faults_prove_confirmation_boundary_cleanup_and_restart
        coordinator_crash_requires_lease_proof_before_retry
        unplanned_coordinator_exit_reclaims_local_lease
        idle_records_background_exchanges_without_creating_logical_events
        normal_telemetry_delivers_current_snapshots_and_rare_alerts_in_order
        alert_burst_records_the_planned_phases_and_queue_recovery
        scheduled_commands_preserve_ids_and_distinguish_retries_rejections_and_timeouts
        rules_and_model_queries_return_the_verified_state
        mixed_workload_serves_both_streams_and_confirms_one_urgent_command)
    foreach(check IN LISTS scenario_checks)
        add_test(NAME "test_benchmark_scenario_${check}"
            COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_benchmark_scenarios.py" "Scenarios.test_${check}"
            --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar"
            --adapters ${scenario_adapters})
        set(scenario_timeout 300)
        if(check MATCHES "^(scale|participant_faults|alert_burst)_")
            # These groups run extra attempts and controls in addition to the full adapter list.
            set(scenario_timeout 600)
        endif()
        set_tests_properties("test_benchmark_scenario_${check}" PROPERTIES LABELS integration TIMEOUT "${scenario_timeout}")
    endforeach()
endif()

if(TARGET benchmark_native)
    add_test(NAME test_benchmark_native_calls
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_native_calls.py"
        --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar")
    add_test(NAME test_benchmark_ffm_calls
        COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_native_calls.py"
        --adapter T09 --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar")
    set_tests_properties(test_benchmark_native_calls test_benchmark_ffm_calls PROPERTIES LABELS integration TIMEOUT 300)
    option(KOHMAR_TEST_JNA "Register tests for an agent JAR built with KOHMAR_JNA=1" OFF)
    if(KOHMAR_TEST_JNA)
        add_test(NAME test_benchmark_jna_calls
            COMMAND Python3::Interpreter -B "${REPOSITORY}/tests/test_native_calls.py"
            --adapter T11 --cpp "$<TARGET_FILE:benchmark_agent>" --jar "${REPOSITORY}/web/server/build/libs/benchmark-agent.jar")
        set_tests_properties(test_benchmark_jna_calls PROPERTIES LABELS integration TIMEOUT 300)
    endif()
endif()
