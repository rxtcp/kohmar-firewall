cmake_minimum_required(VERSION 3.20)
project(ADS VERSION 1.0 LANGUAGES C CXX)

option(BUILD_TESTING "Build the characterization tests" OFF)
option(KOHMAR_BUILD_WIDGETS "Build ADS and the Qt Widgets tests" ON)
include(CTest)
option(KOHMAR_COVERAGE "Instrument userspace targets for coverage" OFF)
if(KOHMAR_COVERAGE)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        add_compile_options(--coverage -O0 -g)
        add_link_options(--coverage)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        get_filename_component(coverage_root "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
        set(coverage_sources "${CMAKE_CURRENT_BINARY_DIR}/llvm-profile-sources.txt")
        file(GENERATE OUTPUT "${coverage_sources}" CONTENT "[clang]
src:${coverage_root}/ADS/*
src:${coverage_root}/Common/*
src:${coverage_root}/PST/*
src:${coverage_root}/SOM/*
src:${coverage_root}/drvctl/*
default:skip
")
        add_compile_options(-fprofile-instr-generate -fcoverage-mapping
            "-fprofile-list=${coverage_sources}" -O0 -g)
        add_link_options(-fprofile-instr-generate)
    else()
        message(FATAL_ERROR "KOHMAR_COVERAGE requires GCC or Clang")
    endif()
endif()

set(CMAKE_INCLUDE_CURRENT_DIR ON)

set(CMAKE_AUTOMOC ON)
include(GNUInstallDirs)
set(CMAKE_AUTOUIC ${KOHMAR_BUILD_WIDGETS})

find_package(QT NAMES Qt5 Qt6 REQUIRED COMPONENTS Core)
set(ads_qt_components Core Network Sql)
if(KOHMAR_BUILD_WIDGETS)
    list(APPEND ads_qt_components Widgets)
endif()
if(QT_VERSION_MAJOR EQUAL 5)
    find_package(Qt5 5.15 REQUIRED COMPONENTS ${ads_qt_components})
else()
    find_package(Qt6 REQUIRED COMPONENTS ${ads_qt_components})
endif()
find_package(Threads REQUIRED)

add_library(ads_common STATIC
    ../Common/ads_paths.cpp ../Common/ads_paths.h
    ../Common/ConnectionTree.cpp ../Common/ConnectionTree.h
    ../Common/adressresolver.cpp ../Common/adressresolver.h
    ../Common/dbmanager.cpp ../Common/dbmanager.h
    ../Common/detection_input.h
    ../Common/netlinkmanager.cpp ../Common/netlinkmanager.h
    ../Common/packet_ring.h
    ../Common/packsreceiver.cpp ../Common/packsreceiver.h
    ../Common/structs.h
    ../Common/utils/ConfigReader.cpp
    ../Common/utils/DaemonService.cpp ../Common/utils/DaemonService.h
    ../Common/utils/Logger.cpp ../Common/utils/Logger.h
    ../Common/utils/LowLevelSocket.cpp ../Common/utils/LowLevelSocket.h
    ../Common/utils/LowLevelThread.cpp ../Common/utils/LowLevelThread.h
    ../Common/utils/NullLogger.cpp ../Common/utils/NullLogger.h
    ../Common/utils/PlatformFactory.cpp ../Common/utils/PlatformFactory.h
    ../Common/utils/Pool.cpp ../Common/utils/Pool.h
    ../Common/utils/PosixThread.cpp ../Common/utils/PosixThread.h
    ../Common/utils/PrintfLogger.cpp ../Common/utils/PrintfLogger.h
    ../Common/utils/Semaphore.cpp ../Common/utils/Semaphore.h
    ../Common/utils/Service.cpp ../Common/utils/Service.h
    ../Common/utils/Signal.cpp ../Common/utils/Signal.h
    ../Common/utils/SocketSignal.cpp ../Common/utils/SocketSignal.h
    ../Common/utils/StdThread.cpp ../Common/utils/StdThread.h
    ../Common/utils/SyslogLogger.cpp ../Common/utils/SyslogLogger.h
    ../Common/utils/Thread.cpp ../Common/utils/Thread.h
    ../Common/utils/UnixLowLevelSocket.cpp ../Common/utils/UnixLowLevelSocket.h
    ../Common/utils/UnixSemaphore.cpp ../Common/utils/UnixSemaphore.h
    ../PST/pst_arithpredictor.cpp ../PST/pst_arithpredictor.h
    ../PST/pst_builder.cpp ../PST/pst_builder.h
    ../PST/pst_common.h
    ../PST/pst_context.cpp ../PST/pst_context.h
    ../PST/pst_node.cpp ../PST/pst_node.h
    ../PST/pst_predictor.cpp ../PST/pst_predictor.h
    ../PST/pst_samples.cpp ../PST/pst_samples.h
    ../SOM/neuron.cpp ../SOM/neuron.h
    ../SOM/samplesom.cpp ../SOM/samplesom.h
    ../SOM/selforganizedmap.cpp ../SOM/selforganizedmap.h
)
set(ads_install_data "${CMAKE_INSTALL_DATADIR}/kohmar-firewall")
file(RELATIVE_PATH ads_data_from_bin "${CMAKE_INSTALL_FULL_BINDIR}"
     "${CMAKE_INSTALL_FULL_DATADIR}/kohmar-firewall")
target_compile_definitions(ads_common PRIVATE ADS_INSTALLED_DATA="${ads_data_from_bin}")

target_compile_features(ads_common PUBLIC cxx_std_23)
set_target_properties(ads_common PROPERTIES CXX_EXTENSIONS ON)
target_link_libraries(ads_common PUBLIC
    Qt${QT_VERSION_MAJOR}::Core
    Qt${QT_VERSION_MAJOR}::Network
    Qt${QT_VERSION_MAJOR}::Sql
    Threads::Threads
)

add_library(ads_application STATIC
    alert_history.cpp alert_history.h
    anomaly_processing.cpp anomaly_processing.h
    automatic_rules.cpp automatic_rules.h
    background_task.h
    detector_training.cpp detector_training.h
    policy_operations.cpp policy_operations.h
)
target_link_libraries(ads_application PUBLIC ads_common)

if(KOHMAR_BUILD_WIDGETS)
    set(ads_data ads.settings readerd.conf icon.png flow.samples http.samples https.samples ftp.samples
        ssh.samples telnet.samples common.samples ../Common/db_firewall.sqlite)
    foreach(asset IN LISTS ads_data)
        get_filename_component(name "${asset}" NAME)
        configure_file("${asset}" "ads-data/${name}" COPYONLY)
        foreach(configuration IN LISTS CMAKE_CONFIGURATION_TYPES)
            configure_file("${asset}" "${configuration}/ads-data/${name}" COPYONLY)
        endforeach()
    endforeach()
    install(FILES ${ads_data} DESTINATION "${ads_install_data}")

    add_library(ads_components STATIC
        addruleform.cpp addruleform.h addruleform.ui
        ads_settings_dialog.cpp ads_settings_dialog.h ads_settings_dialog.ui
        alert_table.h
        anomaly_frame.cpp anomaly_frame.h
        anomaly_reader_flow.cpp anomaly_reader_flow.h
        anomaly_reader_tcp.cpp anomaly_reader_tcp.h
        automatic_rule_table.cpp automatic_rule_table.h
        learning_flow_dialog.cpp learning_flow_dialog.h learning_flow_dialog.ui
        learning_tcp_dialog.cpp learning_tcp_dialog.h learning_tcp_dialog.ui
        mainwindow.cpp mainwindow.h mainwindow.ui
        rulesform.cpp rulesform.h rulesform.ui
    )
    target_link_libraries(ads_components PUBLIC ads_application Qt${QT_VERSION_MAJOR}::Widgets)

    add_executable(ADS WIN32 MACOSX_BUNDLE main.cpp)
    target_link_libraries(ADS PRIVATE ads_components)
    install(TARGETS ADS
        BUNDLE DESTINATION .
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    )
endif()

add_library(legacy_reader STATIC ../Common/reader.cpp ../Common/reader.h)
target_link_libraries(legacy_reader PUBLIC ads_common)
add_executable(kohmar-reader ../Common/reader_main.cpp)
target_link_libraries(kohmar-reader PRIVATE legacy_reader)

if(BUILD_TESTING)
    add_subdirectory(../tests ${CMAKE_CURRENT_BINARY_DIR}/tests)
endif()
