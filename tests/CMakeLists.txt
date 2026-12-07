find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Test)
find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)

get_filename_component(REPOSITORY "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
set(KOHMAR_TEST_QPA_PLATFORM "offscreen" CACHE STRING "Qt platform for headless tests")
set(qpa_environment "QT_QPA_PLATFORM=${KOHMAR_TEST_QPA_PLATFORM}")

option(KOHMAR_TSAN_QTTEST_GDB "Use GDB for the Qt Test receiver fixtures under ThreadSanitizer" OFF)
if(KOHMAR_TSAN_QTTEST_GDB)
    find_program(KOHMAR_GDB gdb REQUIRED)
endif()

function(add_characterization_test name)
    add_executable(${name} ${ARGN})
    target_compile_features(${name} PRIVATE cxx_std_17)
    target_include_directories(${name} PRIVATE "${REPOSITORY}")
    target_link_libraries(${name} PRIVATE Qt${QT_VERSION_MAJOR}::Test)
    if(KOHMAR_TSAN_QTTEST_GDB AND name MATCHES "^test_receiver(_capture|_tcp)?$")
        # Qt Test skips its watchdog under a debugger. CTest still enforces the fixture timeout.
        add_test(NAME ${name} COMMAND "${KOHMAR_GDB}" -q -nx -batch --return-child-result
            -iex "set debuginfod enabled off" -ex "set disable-randomization off" -ex run
            --args $<TARGET_FILE:${name}>)
    else()
        add_test(NAME ${name} COMMAND ${name})
    endif()
    set_tests_properties(${name} PROPERTIES
        ENVIRONMENT "${qpa_environment}"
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
add_library(legacy_platform_test_support STATIC
    support/PlatformFactory.cpp
    support/PlatformFactory.h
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
target_link_libraries(legacy_platform_test_support PRIVATE legacy_reader)
set_target_properties(legacy_platform_test_support PROPERTIES AUTOUIC OFF)
add_library(test_logging STATIC support/NullLogger.cpp)
target_link_libraries(test_logging PRIVATE ads_platform)
set_target_properties(test_logging PROPERTIES AUTOMOC OFF AUTOUIC OFF)

target_sources(test_common PRIVATE support/ConnectionTree.cpp support/Pool.cpp)
target_link_libraries(test_common PRIVATE legacy_platform_test_support legacy_reader test_logging ads_platform dns_resolution)
target_link_libraries(test_common_sockets PRIVATE legacy_platform_test_support)
target_link_libraries(test_receiver PRIVATE test_logging packet_capture Qt${QT_VERSION_MAJOR}::Network)
target_link_libraries(test_receiver_capture PRIVATE packet_capture)
target_link_libraries(test_receiver_tcp PRIVATE test_logging packet_capture Qt${QT_VERSION_MAJOR}::Network)

target_link_options(test_common PRIVATE
    -Wl,--wrap=getaddrinfo,--wrap=syslog,--wrap=openlog,--wrap=closelog,--wrap=pthread_create)
target_link_options(test_common_sockets PRIVATE -Wl,--wrap=bind,--wrap=sleep,--wrap=gethostbyname)
target_link_options(test_pst PRIVATE -Wl,--wrap=strlen,--wrap=_ZN7PstNode13subTreeHeightEv,--wrap=_ZN7PstNode7predictEPd)
target_link_options(test_receiver_capture PRIVATE -Wl,--wrap=_ZN9StdThread5startESt8functionIFvvEE)

set_tests_properties(test_receiver test_receiver_tcp PROPERTIES TIMEOUT 45)
set_tests_properties(test_packet_ring test_receiver_capture PROPERTIES LABELS integration)

add_characterization_test(test_ads_paths test_ads_paths.cpp)
target_link_libraries(test_ads_paths PRIVATE ads_data_paths)

add_characterization_test(test_anomaly_processing test_anomaly_processing.cpp netlink_fixture.cpp)
target_link_libraries(test_anomaly_processing PRIVATE test_logging ads_runtime alert_reactions packet_capture netlink_transport Qt${QT_VERSION_MAJOR}::Network)
add_characterization_test(test_headless_client test_headless_client.cpp runtime_client_fixture.cpp netlink_fixture.cpp)
target_link_libraries(test_headless_client PRIVATE ads_runtime packet_capture sqlite_policy netlink_transport ads_data_paths Qt${QT_VERSION_MAJOR}::Network)
target_link_options(test_headless_client PRIVATE -Wl,--wrap=open)
add_characterization_test(test_detection_context test_detection_context.cpp)
target_link_libraries(test_detection_context PRIVATE detection_application)
add_characterization_test(test_alert_history test_alert_history.cpp)
target_link_libraries(test_alert_history PRIVATE detection_domain)
add_characterization_test(test_policy_operations test_policy_operations.cpp netlink_fixture.cpp)
target_link_libraries(test_policy_operations PRIVATE ads_runtime sqlite_policy netlink_transport ads_data_paths Qt${QT_VERSION_MAJOR}::Network)
add_characterization_test(test_policy_context test_policy_context.cpp)
target_link_libraries(test_policy_context PRIVATE policy_application)
add_characterization_test(test_saved_policy test_saved_policy.cpp)
target_link_libraries(test_saved_policy PRIVATE policy_domain)
set_tests_properties(test_detection_context test_policy_context test_saved_policy test_alert_history
    PROPERTIES LABELS context)

add_library(policy_test_support OBJECT policy_fixture.cpp policy_fixture.h)
target_include_directories(policy_test_support PRIVATE "${REPOSITORY}")
target_compile_definitions(policy_test_support PRIVATE KOHMAR_SOURCE_DIR="${REPOSITORY}")
target_link_libraries(policy_test_support PRIVATE sqlite_policy dns_resolution Qt${QT_VERSION_MAJOR}::Sql
    Qt${QT_VERSION_MAJOR}::Network)
target_link_libraries(test_policy_operations PRIVATE policy_test_support dns_resolution)
target_link_options(test_policy_operations PRIVATE -Wl,--wrap=_ZN11DnsResolver6lookupE7QStringi)
set_tests_properties(test_policy_operations PROPERTIES LABELS integration)
foreach(component IN ITEMS sqlite_policy netlink_transport)
    add_characterization_test(test_${component} test_${component}.cpp netlink_fixture.cpp)
    target_link_libraries(test_${component} PRIVATE policy_test_support sqlite_policy dns_resolution netlink_transport Qt${QT_VERSION_MAJOR}::Sql
        Qt${QT_VERSION_MAJOR}::Network)
    target_link_options(test_${component} PRIVATE -Wl,--wrap=_ZN11DnsResolver6lookupE7QStringi)
    set_tests_properties(test_${component} PROPERTIES LABELS integration)
endforeach()
set(architecture_graph "${PROJECT_BINARY_DIR}/architecture-links.txt")
file(WRITE "${architecture_graph}" "")
foreach(target IN ITEMS policy_domain detection_domain policy_application detection_application
                        alert_reactions pst_model pst_dot pst_demo som_model ads_platform ads_data_paths dns_resolution
                        sqlite_policy netlink_transport packet_capture legacy_reader
                        ads_runtime ads_policy_messages ads_components ads_cli ADS)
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
set(netlink_targets test_anomaly_processing test_policy_operations test_headless_client
    test_sqlite_policy test_netlink_transport)

get_target_property(ads_entry ADS SOURCES)
get_target_property(ads_source_dir ADS SOURCE_DIR)
add_executable(policy_cli_test_process "${ads_source_dir}/${ads_entry}" policy_cli_fixture.cpp netlink_fixture.cpp)
target_include_directories(policy_cli_test_process PRIVATE "${REPOSITORY}")
target_link_libraries(policy_cli_test_process PRIVATE ads_cli ads_data_paths netlink_transport
    Qt${QT_VERSION_MAJOR}::Network)
target_link_options(policy_cli_test_process PRIVATE -Wl,--wrap=main)
add_test(NAME test_policy_cli
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_policy_cli.py"
            $<TARGET_FILE:ADS> $<TARGET_FILE:policy_cli_test_process>)
set_tests_properties(test_policy_cli PROPERTIES LABELS integration TIMEOUT 20)
list(APPEND netlink_targets policy_cli_test_process)

if(KOHMAR_BUILD_WIDGETS)
    list(APPEND netlink_targets test_ads test_ads_policy test_ads_training test_readers)
    target_link_libraries(policy_cli_test_process PRIVATE ads_components)
    add_library(ads_widget_test_support OBJECT
        ads_widget_fixture.cpp ads_widget_fixture.h runtime_client_fixture.cpp netlink_fixture.cpp)
    target_include_directories(ads_widget_test_support PRIVATE "${REPOSITORY}")
    target_compile_definitions(ads_widget_test_support PRIVATE KOHMAR_SOURCE_DIR="${REPOSITORY}")
    target_link_libraries(ads_widget_test_support PRIVATE ads_components packet_capture dns_resolution sqlite_policy netlink_transport
        Qt${QT_VERSION_MAJOR}::Test)
    foreach(target IN ITEMS test_ads test_ads_policy test_ads_training)
        add_characterization_test(${target} ${target}.cpp)
        target_link_libraries(${target} PRIVATE ads_widget_test_support policy_test_support test_logging
            ads_components packet_capture sqlite_policy
            netlink_transport dns_resolution ads_data_paths)
        target_compile_definitions(${target} PRIVATE KOHMAR_SOURCE_DIR="${REPOSITORY}")
        target_link_options(${target} PRIVATE -Wl,--wrap=open,--wrap=_ZN11DnsResolver6lookupE7QStringi)
        set_tests_properties(${target} PROPERTIES TIMEOUT 150)
    endforeach()
    add_characterization_test(test_readers test_readers.cpp netlink_fixture.cpp)
    target_link_libraries(test_readers PRIVATE ads_components alert_reactions packet_capture netlink_transport sqlite_policy
        Qt${QT_VERSION_MAJOR}::Network)
    target_link_options(test_readers PRIVATE
        -Wl,--wrap=_ZN14PacketReceiver18takeTcpObservationEP14TcpObservation
        -Wl,--wrap=_ZN14PacketReceiver19takeFlowObservationEP15FlowObservation
        -Wl,--wrap=_ZN9QDateTime15currentDateTimeEv)

    add_characterization_test(test_som_window test_som_window.cpp)
    target_link_libraries(test_som_window PRIVATE som_window som_model packet_capture)

    function(add_gui_startup_test component main_source)
        set(target test_${component}_startup)
        add_executable(${target} "${main_source}" gui_startup_fixture.cpp)
        target_link_options(${target} PRIVATE -Wl,--wrap=_ZN12QApplication4execEv)
        add_test(NAME ${target}
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_gui_startup.py"
                    $<TARGET_FILE:${target}> ${component} ${ARGN})
        set_tests_properties(${target} PROPERTIES ENVIRONMENT "${qpa_environment}" TIMEOUT 15)
    endfunction()

    add_gui_startup_test(som ../SOM/main.cpp "${REPOSITORY}/SOM")
    target_link_libraries(test_som_startup PRIVATE som_window som_model)
    target_compile_definitions(test_som_startup PRIVATE KOHMAR_STARTUP_GRID="somGrid")

    add_gui_startup_test(ads ../ADS/main.cpp "$<TARGET_FILE_DIR:ADS>/ads-data")
    target_link_libraries(test_ads_startup PRIVATE ads_components ads_data_paths ads_cli)
    target_include_directories(test_ads_startup PRIVATE "${REPOSITORY}")
    target_compile_definitions(test_ads_startup PRIVATE
        KOHMAR_ADS_STARTUP KOHMAR_STARTUP_GRID="tableWidgetSOM")
    target_link_options(test_ads_startup PRIVATE
        -Wl,--wrap=socket,--wrap=open)
    add_test(NAME test_ads_install
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_ads_install.py"
                "${CMAKE_COMMAND}" "${PROJECT_BINARY_DIR}" $<TARGET_FILE:test_ads_startup>
                "${CMAKE_INSTALL_BINDIR}" "${ads_install_data}" "$<CONFIG>")
    set_tests_properties(test_ads_install PROPERTIES
        ENVIRONMENT "${qpa_environment}" LABELS "integration;packaging" TIMEOUT 25)

    find_program(KOHMAR_MAKE NAMES make gmake)
    if(TARGET Qt${QT_VERSION_MAJOR}::qmake AND KOHMAR_MAKE)
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            # qmake parses the compiler's search paths using the selected mkspec.
            set(qmake_spec -spec linux-clang)
        endif()
        add_test(NAME test_som_qmake_package
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" som
                    $<TARGET_FILE:Qt${QT_VERSION_MAJOR}::qmake> "${KOHMAR_MAKE}" "${CMAKE_CXX_COMPILER}" ${qmake_spec})
        set_tests_properties(test_som_qmake_package PROPERTIES
            LABELS "integration;packaging;qmake" PROCESSORS 2 TIMEOUT 240)
        add_test(NAME test_ads_qmake_package
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" ads
                    $<TARGET_FILE:Qt${QT_VERSION_MAJOR}::qmake> "${KOHMAR_MAKE}" "${CMAKE_CXX_COMPILER}" ${qmake_spec})
        set_tests_properties(test_ads_qmake_package PROPERTIES
            LABELS "integration;packaging;qmake" PROCESSORS 2 TIMEOUT 600)
    endif()
endif()

foreach(target IN LISTS netlink_targets)
    target_link_options(${target} PRIVATE
        -Wl,--wrap=socket,--wrap=bind,--wrap=getsockname,--wrap=sendmsg,--wrap=recvmsg,--wrap=close,--wrap=setsockopt)
endforeach()

add_test(NAME test_cleanup_scope
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" clean)
add_test(NAME test_project_lifecycle
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_project_lifecycle.py")
set_tests_properties(test_project_lifecycle PROPERTIES LABELS integration TIMEOUT 45)
add_test(NAME test_cpp_analysis_gate
    COMMAND Python3::Interpreter -m unittest discover -s tests -p test_cpp_analysis_gate.py)
set_tests_properties(test_cpp_analysis_gate PROPERTIES WORKING_DIRECTORY "${REPOSITORY}" TIMEOUT 10)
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
target_link_libraries(receiver_ring_test PRIVATE test_logging ads_runtime packet_capture netlink_transport Qt${QT_VERSION_MAJOR}::Network)
target_link_options(receiver_ring_test PRIVATE -Wl,--wrap=open,--wrap=mmap,--wrap=recvmsg)
foreach(mode IN ITEMS fixture overrun queue-pressure scorer-failure scorer-reads-settings incompatible missing recovery read-only stop-idle application application-idle)
    add_test(NAME test_receiver_ring_${mode} COMMAND receiver_ring_test "${mode}")
    set_tests_properties(test_receiver_ring_${mode} PROPERTIES
        ENVIRONMENT "${qpa_environment}"
        LABELS integration
        TIMEOUT 10)
endforeach()

option(KOHMAR_NETFILTER_STAND "Register tests requiring a configured netfilter VM" OFF)
if(KOHMAR_NETFILTER_STAND)
    add_test(NAME test_netfilter_stand
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_netfilter_stand.py")
    add_test(NAME test_receiver_ring_stand COMMAND receiver_ring_test live)
    set_tests_properties(test_netfilter_stand PROPERTIES LABELS kernel RUN_SERIAL TRUE TIMEOUT 120)
    set_tests_properties(test_receiver_ring_stand PROPERTIES
        ENVIRONMENT "${qpa_environment}"
        LABELS "kernel;integration"
        RUN_SERIAL TRUE
        TIMEOUT 30)
endif()

add_characterization_test(test_legacy_reader test_legacy_reader.cpp)
target_link_libraries(test_legacy_reader PRIVATE legacy_reader)
target_link_options(test_legacy_reader PRIVATE -Wl,--wrap=open,--wrap=mmap,--wrap=pthread_cond_timedwait,--wrap=pthread_mutex_lock,--wrap=sem_wait,--wrap=fork)
add_test(NAME test_legacy_reader_cli
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_legacy_reader_cli.py"
            $<TARGET_FILE:test_legacy_reader> $<TARGET_FILE:kohmar-reader>)
set_tests_properties(test_legacy_reader_cli PROPERTIES TIMEOUT 15)

add_executable(daemon_test_process daemon_fixture.cpp)
target_include_directories(daemon_test_process PRIVATE "${REPOSITORY}")
target_link_libraries(daemon_test_process PRIVATE legacy_reader)
target_link_options(daemon_test_process PRIVATE -Wl,--wrap=open,--wrap=fork,--wrap=ftruncate,--wrap=pipe2,--wrap=setsid)
add_test(NAME test_daemon
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_daemon.py"
            $<TARGET_FILE:daemon_test_process>)
set_tests_properties(test_daemon PROPERTIES TIMEOUT 15)

if(KOHMAR_COVERAGE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    foreach(target IN ITEMS daemon_test_process test_common_sockets test_legacy_reader)
        target_sources(${target} PRIVATE coverage_exit_fixture.cpp)
        target_link_options(${target} PRIVATE -Wl,--wrap=_Exit)
    endforeach()
    get_property(test_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
    list(REMOVE_ITEM test_targets capture_benchmark)
    set(coverage_objects "")
    foreach(target IN ITEMS ADS SOM pst_demo kohmar-reader ads_drvctl)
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
    if(KOHMAR_BUILD_WIDGETS)
        add_test(NAME test_coverage_manifest
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" coverage
                    "${CMAKE_BINARY_DIR}" "$<CONFIG>" ${CMAKE_CONFIGURATION_TYPES})
    endif()
endif()

if(KOHMAR_BUILD_WIDGETS AND TARGET ads_drvctl)
    add_test(NAME test_installed_products
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_installed_products.py"
                "${CMAKE_COMMAND}" "${PROJECT_BINARY_DIR}" "${CMAKE_INSTALL_BINDIR}"
                "${ads_install_data}" "$<CONFIG>")
    set_tests_properties(test_installed_products PROPERTIES
        ENVIRONMENT "${qpa_environment}" LABELS "integration;packaging" TIMEOUT 45)
endif()
