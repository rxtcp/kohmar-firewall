add_library(ads_platform STATIC
    utils/ip_protocol_names.h
    utils/ConfigReader.cpp utils/ConfigReader.h
    utils/DaemonService.cpp utils/DaemonService.h
    utils/Logger.cpp utils/Logger.h
    utils/LowLevelSocket.cpp utils/LowLevelSocket.h
    utils/LowLevelThread.cpp utils/LowLevelThread.h
    utils/NullLogger.cpp utils/NullLogger.h
    utils/PlatformFactory.cpp utils/PlatformFactory.h
    utils/service_pid_files.cpp utils/service_pid_files.h
    utils/Pool.cpp utils/Pool.h
    utils/PosixThread.cpp utils/PosixThread.h
    utils/PrintfLogger.cpp utils/PrintfLogger.h
    utils/Service.cpp utils/Service.h
    utils/Signal.cpp utils/Signal.h
    utils/SocketSignal.cpp utils/SocketSignal.h
    utils/StdThread.cpp utils/StdThread.h
    utils/SyslogLogger.cpp utils/SyslogLogger.h
    utils/Thread.cpp utils/Thread.h
    utils/UnixLowLevelSocket.cpp utils/UnixLowLevelSocket.h
    utils/Semaphore.cpp utils/Semaphore.h
    utils/UnixSemaphore.cpp utils/UnixSemaphore.h
)
target_compile_features(ads_platform PUBLIC cxx_std_17)
target_link_libraries(ads_platform PUBLIC Qt${QT_VERSION_MAJOR}::Core Threads::Threads)
set_target_properties(ads_platform PROPERTIES AUTOUIC OFF)

add_library(ads_data_paths STATIC ads_paths.cpp ads_paths.h)
target_link_libraries(ads_data_paths PUBLIC Qt${QT_VERSION_MAJOR}::Core)
set_target_properties(ads_data_paths PROPERTIES AUTOMOC OFF AUTOUIC OFF)
target_compile_definitions(ads_data_paths PRIVATE ADS_INSTALLED_DATA="${ads_data_from_bin}")

add_library(dns_resolution STATIC
    dns_resolver.cpp dns_resolver.h
    policy_name_resolver.cpp policy_name_resolver.h
)
target_compile_features(dns_resolution PUBLIC cxx_std_17)
target_link_libraries(dns_resolution PUBLIC Qt${QT_VERSION_MAJOR}::Network
    PRIVATE policy_application Threads::Threads)
set_target_properties(dns_resolution PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_library(sqlite_policy STATIC
    dbmanager.cpp dbmanager.h
    sqlite_policy_schema.cpp sqlite_policy_schema.h
    sqlite_rule_row.cpp sqlite_rule_row.h
)
target_link_libraries(sqlite_policy PUBLIC policy_application PRIVATE ads_data_paths Qt${QT_VERSION_MAJOR}::Sql Qt${QT_VERSION_MAJOR}::Network)
set_target_properties(sqlite_policy PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_library(netlink_transport STATIC
    netlinkmanager.cpp netlinkmanager.h
    netlink_codec.cpp netlink_codec.h
)
target_link_libraries(netlink_transport PUBLIC policy_domain PRIVATE Threads::Threads)
set_target_properties(netlink_transport PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_library(packet_capture STATIC
    ConnectionTree.cpp ConnectionTree.h
    flow_samples.h
    packet_ring.h
    packet_receiver.cpp packet_receiver.h
    packet_receiver_impl.h
    receiver_capture.cpp
    receiver_settings.cpp
    receiver_tcp_models.cpp
    receiver_tcp_sessions.cpp
    receiver_flow_model.cpp
    receiver_flow_window.cpp
)
target_link_libraries(packet_capture PUBLIC ads_platform detection_domain pst_model som_model
    PRIVATE ads_data_paths)
set_target_properties(packet_capture PROPERTIES CXX_EXTENSIONS ON AUTOUIC OFF)

add_library(legacy_reader STATIC
    reader.cpp reader.h
    legacy_reader_cli.cpp legacy_reader_service.h
)
target_compile_features(legacy_reader PUBLIC cxx_std_23)
target_link_libraries(legacy_reader PUBLIC ads_platform)
set_target_properties(legacy_reader PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_executable(kohmar-reader reader_main.cpp)
target_link_libraries(kohmar-reader PRIVATE legacy_reader)

set_target_properties(kohmar-reader PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
install(TARGETS kohmar-reader RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES readerd.conf DESTINATION "${ads_install_data}/reader")
