find_package(Qt${QT_VERSION_MAJOR} REQUIRED COMPONENTS Test)
find_package(Python3 3.9 REQUIRED COMPONENTS Interpreter)

get_filename_component(REPOSITORY "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
set(KOHMAR_TEST_QPA_PLATFORM "offscreen" CACHE STRING "Qt platform for headless tests")
set(qpa_environment "QT_QPA_PLATFORM=${KOHMAR_TEST_QPA_PLATFORM}")

function(add_characterization_test name)
    add_executable(${name} ${ARGN})
    target_compile_features(${name} PRIVATE cxx_std_17)
    target_include_directories(${name} PRIVATE "${REPOSITORY}")
    target_link_libraries(${name} PRIVATE Qt${QT_VERSION_MAJOR}::Test)
    add_test(NAME ${name} COMMAND ${name})
    set_tests_properties(${name} PROPERTIES
        ENVIRONMENT "${qpa_environment}"
        TIMEOUT 20
    )
endfunction()

foreach(component IN ITEMS pst som common receiver)
    add_characterization_test(test_${component} test_${component}.cpp)
    target_link_libraries(test_${component} PRIVATE ads_common)
endforeach()

target_link_options(test_common PRIVATE
    -Wl,--wrap=bind,--wrap=sleep,--wrap=gethostbyname,--wrap=getaddrinfo,--wrap=syslog,--wrap=openlog,--wrap=closelog,--wrap=pthread_create)
target_link_options(test_pst PRIVATE -Wl,--wrap=strlen,--wrap=_ZN7PstNode13subTreeHeightEv,--wrap=_ZN7PstNode7predictEPd)
target_link_options(test_receiver PRIVATE -Wl,--wrap=_ZN9StdThread5startESt8functionIFvvEE)

set_tests_properties(test_receiver PROPERTIES TIMEOUT 45)

add_characterization_test(test_anomaly_processing test_anomaly_processing.cpp netlink_fixture.cpp)
target_link_libraries(test_anomaly_processing PRIVATE ads_application)
add_characterization_test(test_policy_operations test_policy_operations.cpp netlink_fixture.cpp)
target_link_libraries(test_policy_operations PRIVATE ads_application)
set(netlink_targets test_anomaly_processing test_policy_operations)

if(TARGET ADS)
    list(APPEND netlink_targets test_ads test_readers policy_cli_test_process)
    add_characterization_test(test_ads test_ads.cpp netlink_fixture.cpp)
    target_link_libraries(test_ads PRIVATE ads_components)
    target_compile_definitions(test_ads PRIVATE KOHMAR_SOURCE_DIR="${REPOSITORY}")
    target_link_options(test_ads PRIVATE -Wl,--wrap=_ZN14AdressResolver7resolveE7QString)
    set_tests_properties(test_ads PROPERTIES TIMEOUT 150)
    add_characterization_test(test_readers test_readers.cpp netlink_fixture.cpp)
    target_link_libraries(test_readers PRIVATE ads_components)
    add_executable(policy_cli_test_process ../ADS/main.cpp policy_cli_fixture.cpp netlink_fixture.cpp)
    target_include_directories(policy_cli_test_process PRIVATE "${REPOSITORY}")
    target_link_libraries(policy_cli_test_process PRIVATE ads_components)
    target_link_options(policy_cli_test_process PRIVATE -Wl,--wrap=main)
    add_test(NAME test_policy_cli
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_policy_cli.py"
                $<TARGET_FILE:ADS> $<TARGET_FILE:policy_cli_test_process>)
    set_tests_properties(test_policy_cli PROPERTIES LABELS integration TIMEOUT 20)
    target_link_options(test_readers PRIVATE
        -Wl,--wrap=_ZN13PacksReceiver22getTcpAnomalyFromQueueEP14AnomalyNodeTCP
        -Wl,--wrap=_ZN13PacksReceiver23getFlowAnomalyFromQueueEP15AnomalyNodeFlow
        -Wl,--wrap=_ZN9QDateTime15currentDateTimeEv)

    add_library(som_window OBJECT
        ../SOM/mainwindow.cpp ../SOM/mainwindow.h ../SOM/mainwindow.ui)
    target_link_libraries(som_window PUBLIC Qt${QT_VERSION_MAJOR}::Widgets)
    add_characterization_test(test_som_window test_som_window.cpp)
    target_link_libraries(test_som_window PRIVATE som_window ads_common)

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
    target_link_libraries(test_som_startup PRIVATE som_window ads_common)
    target_compile_definitions(test_som_startup PRIVATE KOHMAR_STARTUP_GRID="table")

    add_gui_startup_test(ads ../ADS/main.cpp "$<TARGET_FILE_DIR:ADS>/ads-data")
    target_link_libraries(test_ads_startup PRIVATE ads_components)
    target_include_directories(test_ads_startup PRIVATE "${REPOSITORY}")
    target_compile_definitions(test_ads_startup PRIVATE
        KOHMAR_ADS_STARTUP KOHMAR_STARTUP_GRID="tableWidgetSOM")
    target_link_options(test_ads_startup PRIVATE
        -Wl,--wrap=socket,--wrap=open)
    add_test(NAME test_ads_install
        COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_ads_install.py"
                "${CMAKE_COMMAND}" "${PROJECT_BINARY_DIR}" $<TARGET_FILE:test_ads_startup>
                "${CMAKE_INSTALL_BINDIR}" "${ads_install_data}" "$<CONFIG>")
    set_tests_properties(test_ads_install PROPERTIES ENVIRONMENT "${qpa_environment}" LABELS integration TIMEOUT 25)

    find_program(KOHMAR_MAKE NAMES make gmake)
    if(TARGET Qt${QT_VERSION_MAJOR}::qmake AND KOHMAR_MAKE)
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            # qmake parses the compiler's search paths using the selected mkspec.
            set(qmake_spec -spec linux-clang)
        endif()
        add_test(NAME test_som_qmake_package
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" som
                    $<TARGET_FILE:Qt${QT_VERSION_MAJOR}::qmake> "${KOHMAR_MAKE}" "${CMAKE_CXX_COMPILER}" ${qmake_spec})
        set_tests_properties(test_som_qmake_package PROPERTIES LABELS "integration;qmake" PROCESSORS 2 TIMEOUT 120)
        add_test(NAME test_ads_qmake_package
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" ads
                    $<TARGET_FILE:Qt${QT_VERSION_MAJOR}::qmake> "${KOHMAR_MAKE}" "${CMAKE_CXX_COMPILER}" ${qmake_spec})
        set_tests_properties(test_ads_qmake_package PROPERTIES LABELS "integration;qmake" PROCESSORS 2 TIMEOUT 240)
    endif()
endif()

foreach(target IN LISTS netlink_targets)
    target_link_options(${target} PRIVATE
        -Wl,--wrap=socket,--wrap=bind,--wrap=getsockname,--wrap=sendmsg,--wrap=recvmsg,--wrap=close,--wrap=setsockopt)
endforeach()

add_test(NAME test_cleanup_scope
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" clean)
add_test(NAME test_cpp_analysis_gate
    COMMAND Python3::Interpreter -m unittest discover -s tests -p test_cpp_analysis_gate.py)
set_tests_properties(test_cpp_analysis_gate PROPERTIES WORKING_DIRECTORY "${REPOSITORY}" TIMEOUT 10)
add_test(NAME test_coverage_diagnostics
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_coverage_diagnostics.py")

add_executable(pst_demo ../PST/main.cpp)
target_link_libraries(pst_demo PRIVATE ads_common)
add_test(NAME test_pst_cli
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_pst_cli.py"
            $<TARGET_FILE:pst_demo>)
set_tests_properties(test_pst_cli PROPERTIES TIMEOUT 15)

set(drvctl_sources
    ../drvctl/ads_drvctl.cpp
    ../Common/utils/ConfigReader.cpp
    ../Common/utils/Logger.cpp
    ../Common/utils/PrintfLogger.cpp
)
add_executable(drvctl_test_process ${drvctl_sources} drvctl_fixture.cpp)
target_compile_definitions(drvctl_test_process PRIVATE
    ADS_PROC_DEVICES_PATH="proc-devices.fixture" ADS_DRVCTL_LOCK_PATH="drvctl.fixture.lock")
target_link_options(drvctl_test_process PRIVATE
    -Wl,--wrap=posix_spawnp,--wrap=waitpid,--wrap=open,--wrap=mknod,--wrap=lstat,--wrap=chmod,--wrap=write,--wrap=unlink,--wrap=sleep,--wrap=close,--wrap=access)
add_test(NAME test_drvctl
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_drvctl.py"
            $<TARGET_FILE:drvctl_test_process>)
set_tests_properties(test_drvctl PROPERTIES TIMEOUT 20)

add_executable(receiver_ring_test test_receiver_ring.cpp)
target_include_directories(receiver_ring_test PRIVATE "${REPOSITORY}")
target_link_libraries(receiver_ring_test PRIVATE ads_common)
target_link_options(receiver_ring_test PRIVATE -Wl,--wrap=open,--wrap=mmap,--wrap=recvmsg)
foreach(mode IN ITEMS fixture overrun queue-pressure incompatible missing recovery read-only stop-idle)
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
    set_tests_properties(test_netfilter_stand PROPERTIES LABELS kernel TIMEOUT 15)
    set_tests_properties(test_receiver_ring_stand PROPERTIES
        ENVIRONMENT "${qpa_environment}"
        LABELS "kernel;integration"
        RUN_SERIAL TRUE
        TIMEOUT 15)
endif()

add_characterization_test(test_legacy_reader test_legacy_reader.cpp)
target_link_libraries(test_legacy_reader PRIVATE legacy_reader)
target_link_options(test_legacy_reader PRIVATE -Wl,--wrap=open,--wrap=mmap,--wrap=pthread_cond_timedwait,--wrap=sem_wait,--wrap=fork)
add_test(NAME test_legacy_reader_cli
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_legacy_reader_cli.py"
            $<TARGET_FILE:test_legacy_reader> $<TARGET_FILE:kohmar-reader>)
set_tests_properties(test_legacy_reader_cli PROPERTIES TIMEOUT 15)

add_executable(daemon_test_process daemon_fixture.cpp)
target_include_directories(daemon_test_process PRIVATE "${REPOSITORY}")
target_link_libraries(daemon_test_process PRIVATE ads_common)
target_link_options(daemon_test_process PRIVATE -Wl,--wrap=open,--wrap=fork,--wrap=ftruncate,--wrap=pipe2,--wrap=setsid)
add_test(NAME test_daemon
    COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_daemon.py"
            $<TARGET_FILE:daemon_test_process>)
set_tests_properties(test_daemon PROPERTIES TIMEOUT 15)

if(KOHMAR_COVERAGE AND CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    foreach(target IN ITEMS daemon_test_process test_common test_legacy_reader)
        target_sources(${target} PRIVATE coverage_exit_fixture.cpp)
        target_link_options(${target} PRIVATE -Wl,--wrap=_Exit)
    endforeach()
    get_property(test_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
    set(coverage_objects "$<TARGET_FILE:kohmar-reader>\n")
    if(TARGET ADS)
        string(PREPEND coverage_objects "$<TARGET_FILE:ADS>\n")
    endif()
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
    if(TARGET ADS)
        add_test(NAME test_coverage_manifest
            COMMAND Python3::Interpreter "${CMAKE_CURRENT_SOURCE_DIR}/test_build_artifacts.py" coverage
                    "${CMAKE_BINARY_DIR}" "$<CONFIG>" ${CMAKE_CONFIGURATION_TYPES})
    endif()
endif()
