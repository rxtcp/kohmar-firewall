include(Assets.cmake)

add_library(ads_cli STATIC policy_cli.cpp policy_cli.h)
target_link_libraries(ads_cli PRIVATE ads_runtime ads_data_paths)
set_target_properties(ads_cli PROPERTIES AUTOMOC OFF AUTOUIC OFF)

if(KOHMAR_BUILD_WIDGETS)
    include(WidgetTargets.cmake)
    add_executable(ADS WIN32 MACOSX_BUNDLE main.cpp)
    target_link_libraries(ADS PRIVATE ads_components ads_data_paths)
else()
    add_executable(ADS main_cli.cpp)
endif()

target_link_libraries(ADS PRIVATE ads_cli)
set_target_properties(ADS PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
install(TARGETS ADS BUNDLE DESTINATION . RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
