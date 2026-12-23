include("${CMAKE_CURRENT_LIST_DIR}/Assets.cmake")

add_library(ads_policy_messages STATIC messages/policy_message.cpp messages/policy_message.h)
target_link_libraries(ads_policy_messages PUBLIC Qt6::Core PRIVATE policy_domain)
set_target_properties(ads_policy_messages PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_library(ads_cli STATIC cli/policy_cli.cpp cli/policy_cli.h)
target_link_libraries(ads_cli PRIVATE ads_runtime ads_data_paths ads_policy_messages)
set_target_properties(ads_cli PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_executable(ADS cli/main.cpp)
target_link_libraries(ADS PRIVATE ads_cli)
set_target_properties(ADS PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
install(TARGETS ADS RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")

add_library(ads_device STATIC
    daemon/device_protocol.cpp daemon/device_protocol.h
    daemon/device_metrics.cpp daemon/device_metrics.h
    daemon/device_reporter.cpp daemon/device_reporter.h
    daemon/device_wire.cpp daemon/device_wire.h
    daemon/device_client.cpp daemon/device_client.h
    daemon/device_commands.cpp daemon/device_commands.h)
target_link_libraries(ads_device PUBLIC ads_runtime Qt6::Network PRIVATE ads_policy_messages)
set_target_properties(ads_device PROPERTIES AUTOMOC OFF AUTOUIC OFF)
option(KOHMAR_DEVICE_PROTOBUF "Enable the staged HTTPS/Protobuf device exchange" OFF)
if(KOHMAR_DEVICE_PROTOBUF)
    find_package(Protobuf 33.5.0 EXACT CONFIG REQUIRED)
    add_library(ads_device_protobuf STATIC daemon/device_protobuf.cpp)
    set_target_properties(ads_device_protobuf PROPERTIES AUTOMOC OFF AUTOUIC OFF)
    protobuf_generate(TARGET ads_device_protobuf LANGUAGE cpp APPEND_PATH
        PROTOS "${KOHMAR_SOURCE_DIR}/contracts/v1/device_exchange.proto")
    target_include_directories(ads_device_protobuf PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
    target_link_libraries(ads_device_protobuf PRIVATE Qt6::Core protobuf::libprotobuf)
    target_compile_definitions(ads_device PRIVATE KOHMAR_DEVICE_PROTOBUF)
    target_link_libraries(ads_device PRIVATE ads_device_protobuf)
endif()
add_executable(adsd daemon/main.cpp)
target_link_libraries(adsd PRIVATE ads_device ads_data_paths)
set_target_properties(adsd PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" AUTOMOC OFF AUTOUIC OFF)
install(TARGETS adsd RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
if(TARGET ads_drvctl)
    configure_file("${KOHMAR_SOURCE_DIR}/packaging/kohmar-adsd.service.in"
        "${PROJECT_BINARY_DIR}/kohmar-adsd.service" @ONLY)
    install(FILES "${PROJECT_BINARY_DIR}/kohmar-adsd.service"
        DESTINATION "lib/systemd/system")
    install(PROGRAMS "${KOHMAR_SOURCE_DIR}/tools/project_lifecycle.py"
        "${KOHMAR_SOURCE_DIR}/tools/firewall_standby.py"
        DESTINATION "${CMAKE_INSTALL_LIBEXECDIR}/kohmar-firewall")
endif()

if(KOHMAR_BUILD_EVAL)
    execute_process(COMMAND git rev-parse --short=12 HEAD
        WORKING_DIRECTORY "${KOHMAR_SOURCE_DIR}" OUTPUT_VARIABLE eval_revision
        OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    if(eval_revision)
        execute_process(COMMAND git diff --quiet HEAD
            WORKING_DIRECTORY "${KOHMAR_SOURCE_DIR}" RESULT_VARIABLE eval_changes)
        if(eval_changes EQUAL 1)
            string(APPEND eval_revision "-dirty")
        endif()
    else()
        set(eval_revision "${PROJECT_NAME}-${PROJECT_VERSION}")
    endif()
    add_executable(ads_eval cli/eval_main.cpp)
    target_link_libraries(ads_eval PRIVATE ads_evaluation)
    target_compile_definitions(ads_eval PRIVATE
        KOHMAR_EVAL_REVISION="${eval_revision}"
        KOHMAR_EVAL_COMPILER="${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}"
        KOHMAR_EVAL_CONFIGURATION="$<CONFIG>")
    set_target_properties(ads_eval PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
        AUTOMOC OFF AUTOUIC OFF)
    install(TARGETS ads_eval RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
    foreach(tool IN ITEMS dataset_evaluation.py dataset_research.py benchmark_pcap.py)
        configure_file("${KOHMAR_SOURCE_DIR}/tools/${tool}" "${PROJECT_BINARY_DIR}/ads-tools/${tool}" COPYONLY)
        install(FILES "${KOHMAR_SOURCE_DIR}/tools/${tool}" DESTINATION "${ads_install_data}/tools")
    endforeach()
endif()
