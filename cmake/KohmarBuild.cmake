set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BUILD_TESTING "Build the characterization tests" OFF)
option(KOHMAR_BUILD_WIDGETS "Build Qt Widgets applications and tests" ON)
option(KOHMAR_BUILD_QT "Build applications and libraries using Qt" ON)
option(KOHMAR_BUILD_EVAL "Build the offline PCAP evaluator" OFF)
option(KOHMAR_BUILD_DRVCTL "Build the module controller" ON)
include(CTest)
include(GNUInstallDirs)
find_package(Threads REQUIRED)
get_filename_component(KOHMAR_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)
set(ads_install_data "${CMAKE_INSTALL_DATADIR}/kohmar-firewall")
file(RELATIVE_PATH ads_data_from_bin "${CMAKE_INSTALL_FULL_BINDIR}"
    "${CMAKE_INSTALL_FULL_DATADIR}/kohmar-firewall")
option(KOHMAR_COVERAGE "Instrument userspace targets for coverage" OFF)
if(KOHMAR_COVERAGE)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        add_compile_options(--coverage -O0 -g)
        add_link_options(--coverage)
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        set(coverage_root "${KOHMAR_SOURCE_DIR}")
        set(coverage_sources "${CMAKE_CURRENT_BINARY_DIR}/llvm-profile-sources.txt")
        file(GENERATE OUTPUT "${coverage_sources}" CONTENT "[clang]
src:${coverage_root}/ADS/*
src:${coverage_root}/Application/*
src:${coverage_root}/Capture/*
src:${coverage_root}/Platform/*
src:${coverage_root}/KernelAbi/*
src:${coverage_root}/Detection/*
src:${coverage_root}/Policy/*
src:${coverage_root}/Runtime/*
src:${coverage_root}/PST/*
src:${coverage_root}/SOM/*
src:${coverage_root}/drvctl/*
src:${coverage_root}/tests/support/*
default:skip
")
        add_compile_options(-fprofile-instr-generate -fcoverage-mapping
            "-fprofile-list=${coverage_sources}" -O0 -g)
        add_link_options(-fprofile-instr-generate)
    else()
        message(FATAL_ERROR "KOHMAR_COVERAGE requires GCC or Clang")
    endif()
endif()

add_subdirectory("${KOHMAR_SOURCE_DIR}/drvctl" "${PROJECT_BINARY_DIR}/components/drvctl")
if(NOT KOHMAR_BUILD_QT)
    if(BUILD_TESTING)
        if(NOT TARGET ads_drvctl)
            message(FATAL_ERROR "BUILD_TESTING requires at least one enabled product")
        endif()
        include("${KOHMAR_SOURCE_DIR}/tests/DrvctlTest.cmake")
    endif()
    return()
endif()

set(CMAKE_INCLUDE_CURRENT_DIR ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTOUIC ${KOHMAR_BUILD_WIDGETS})

set(KOHMAR_QT_MAJOR_VERSION "" CACHE STRING "Qt major version (5 or 6, empty for auto-detection)")
set_property(CACHE KOHMAR_QT_MAJOR_VERSION PROPERTY STRINGS "" "5" "6")
if(KOHMAR_QT_MAJOR_VERSION STREQUAL "")
    find_package(QT NAMES Qt5 Qt6 REQUIRED COMPONENTS Core)
elseif(KOHMAR_QT_MAJOR_VERSION MATCHES "^[56]$")
    set(QT_VERSION_MAJOR "${KOHMAR_QT_MAJOR_VERSION}")
else()
    message(FATAL_ERROR "KOHMAR_QT_MAJOR_VERSION must be 5 or 6")
endif()
set(ads_qt_components Core Network Sql)
if(KOHMAR_BUILD_WIDGETS)
    list(APPEND ads_qt_components Widgets)
endif()
if(QT_VERSION_MAJOR EQUAL 5)
    find_package(Qt5 5.15 REQUIRED COMPONENTS ${ads_qt_components})
else()
    find_package(Qt6 REQUIRED COMPONENTS ${ads_qt_components})
endif()
foreach(component IN ITEMS Detection Policy Application PST SOM Runtime/data Policy/adapters/dns Policy/adapters/sqlite
                           Policy/adapters/netlink Platform Capture Runtime)
    add_subdirectory("${KOHMAR_SOURCE_DIR}/${component}" "${PROJECT_BINARY_DIR}/components/${component}")
endforeach()

if(CMAKE_CURRENT_SOURCE_DIR STREQUAL "${KOHMAR_SOURCE_DIR}/ADS")
    include("${KOHMAR_SOURCE_DIR}/ADS/cmake/ClientTargets.cmake")
else()
    add_subdirectory("${KOHMAR_SOURCE_DIR}/ADS" "${PROJECT_BINARY_DIR}/components/ADS")
endif()

if(KOHMAR_BUILD_WIDGETS AND TARGET ads_drvctl)
    # Build both userspace executables before starting the capture session from CLion.
    add_custom_target(kohmar_session DEPENDS ADS ads_drvctl)
endif()

function(check_layer_links target)
    get_target_property(links ${target} LINK_LIBRARIES)
    foreach(dependency IN LISTS links)
        if(NOT dependency IN_LIST ARGN)
            message(FATAL_ERROR "${target} cannot depend on ${dependency}")
        endif()
    endforeach()
endfunction()

check_layer_links(policy_domain Qt${QT_VERSION_MAJOR}::Core)
check_layer_links(detection_domain Qt${QT_VERSION_MAJOR}::Core)
check_layer_links(pst_model Qt${QT_VERSION_MAJOR}::Core)
check_layer_links(pst_dot pst_model Qt${QT_VERSION_MAJOR}::Core)
check_layer_links(pst_demo pst_model pst_dot)
check_layer_links(som_model Qt${QT_VERSION_MAJOR}::Core)
check_layer_links(ads_platform Qt${QT_VERSION_MAJOR}::Core Threads::Threads)
check_layer_links(ads_data_paths Qt${QT_VERSION_MAJOR}::Core)
check_layer_links(dns_resolution Qt${QT_VERSION_MAJOR}::Network policy_application Threads::Threads)
check_layer_links(sqlite_policy policy_application Qt${QT_VERSION_MAJOR}::Sql
    ads_data_paths Qt${QT_VERSION_MAJOR}::Network)
check_layer_links(netlink_transport policy_domain policy_application Threads::Threads)
check_layer_links(packet_capture ads_platform detection_domain pst_model som_model ads_data_paths)
check_layer_links(policy_application policy_domain)
check_layer_links(detection_application detection_domain)
check_layer_links(alert_reactions detection_application policy_application)
check_layer_links(ads_runtime detection_application policy_application alert_reactions
    packet_capture sqlite_policy netlink_transport ads_data_paths dns_resolution)
check_layer_links(ads_policy_messages policy_domain Qt${QT_VERSION_MAJOR}::Core)
check_layer_links(ads_cli ads_runtime ads_data_paths ads_policy_messages)
if(TARGET ads_eval)
    check_layer_links(packet_replay packet_capture ads_data_paths)
    check_layer_links(ads_evaluation packet_replay)
    check_layer_links(ads_eval ads_evaluation)
endif()
if(TARGET ads_components)
    check_layer_links(ads_components ads_runtime Qt${QT_VERSION_MAJOR}::Widgets Qt${QT_VERSION_MAJOR}::Network
        ads_policy_messages)
    check_layer_links(ADS ads_components ads_data_paths ads_cli)
else()
    check_layer_links(ADS ads_cli)
endif()

if(BUILD_TESTING)
    add_subdirectory("${KOHMAR_SOURCE_DIR}/tests" "${PROJECT_BINARY_DIR}/tests")
endif()
