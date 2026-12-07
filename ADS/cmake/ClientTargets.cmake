include("${CMAKE_CURRENT_LIST_DIR}/Assets.cmake")

add_library(ads_policy_messages STATIC messages/policy_message.cpp messages/policy_message.h)
target_link_libraries(ads_policy_messages PUBLIC Qt${QT_VERSION_MAJOR}::Core PRIVATE policy_domain)
set_target_properties(ads_policy_messages PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_library(ads_cli STATIC cli/policy_cli.cpp cli/policy_cli.h)
target_link_libraries(ads_cli PRIVATE ads_runtime ads_data_paths ads_policy_messages)
set_target_properties(ads_cli PROPERTIES AUTOMOC OFF AUTOUIC OFF)

if(KOHMAR_BUILD_WIDGETS)
    include("${CMAKE_CURRENT_LIST_DIR}/WidgetTargets.cmake")
    add_executable(ADS WIN32 MACOSX_BUNDLE widgets/main.cpp)
    target_link_libraries(ADS PRIVATE ads_components ads_data_paths)
else()
    add_executable(ADS cli/main.cpp)
endif()

target_link_libraries(ADS PRIVATE ads_cli)
set_target_properties(ADS PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
install(TARGETS ADS BUNDLE DESTINATION . RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
