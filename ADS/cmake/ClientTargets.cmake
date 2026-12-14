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
endif()
