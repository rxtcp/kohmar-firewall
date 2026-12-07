add_library(legacy_reader STATIC
    reader.cpp reader.h
    legacy_reader_cli.cpp
    legacy_reader_service.h
    service/DaemonService.cpp
    service/DaemonService.h
    service/Service.cpp
    service/Service.h
    service/SyslogLogger.cpp
    service/SyslogLogger.h
    service/service_pid_files.cpp
    service/service_pid_files.h
    threading/LowLevelThread.cpp
    threading/LowLevelThread.h
    threading/PosixThread.cpp
    threading/PosixThread.h
    threading/Thread.cpp
    threading/Thread.h
)
target_compile_features(legacy_reader PUBLIC cxx_std_23)
target_link_libraries(legacy_reader PUBLIC ads_platform)
set_target_properties(legacy_reader PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_executable(kohmar-reader reader_main.cpp)
target_link_libraries(kohmar-reader PRIVATE legacy_reader)

set_target_properties(kohmar-reader PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
install(TARGETS kohmar-reader RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES readerd.conf DESTINATION "${ads_install_data}/reader")
