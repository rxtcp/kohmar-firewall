function(add_drvctl_program target)
    set(component "${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
    add_executable(${target}
        "${component}/ads_drvctl.cpp"
        "${component}/module_settings.cpp"
        "${component}/system_operations.cpp"
        "${component}/../Platform/config/ConfigReader.cpp"
        "${component}/../Platform/logging/Logger.cpp"
        "${component}/../Platform/logging/PrintfLogger.cpp"
        ${ARGN}
    )
    set_target_properties(${target} PROPERTIES
        CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF
        AUTOMOC OFF AUTOUIC OFF RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}"
    )
    target_link_libraries(${target} PRIVATE Threads::Threads)
endfunction()

if(KOHMAR_BUILD_DRVCTL)
    add_drvctl_program(ads_drvctl)
    install(TARGETS ads_drvctl RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
    install(FILES module.conf DESTINATION "${ads_install_data}/drvctl")
endif()
