add_library(som_model STATIC
    som_cell.cpp som_cell.h
    som_sample_file.cpp som_sample_file.h
    som_training_sample.cpp som_training_sample.h
    selforganizedmap.cpp selforganizedmap.h
    training_parameters.cpp training_parameters.h
)
target_compile_features(som_model PUBLIC cxx_std_23)
target_link_libraries(som_model PUBLIC Qt${QT_VERSION_MAJOR}::Core)
set_target_properties(som_model PROPERTIES AUTOMOC OFF AUTOUIC OFF)

if(KOHMAR_BUILD_WIDGETS)
    add_library(som_window OBJECT mainwindow.cpp mainwindow.h mainwindow.ui
        som_demo_session.cpp som_demo_session.h)
    target_link_libraries(som_window PUBLIC som_model Qt${QT_VERSION_MAJOR}::Widgets)
    file(RELATIVE_PATH som_data_relative "${CMAKE_INSTALL_FULL_BINDIR}"
        "${CMAKE_INSTALL_FULL_DATADIR}/kohmar-firewall/som")
    target_compile_definitions(som_window PRIVATE SOM_INSTALLED_DATA="${som_data_relative}")

    add_executable(SOM main.cpp)
    target_link_libraries(SOM PRIVATE som_window)
    set_target_properties(SOM PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
    foreach(asset IN ITEMS flow.samples toRecognize.dat)
        configure_file("${asset}" "${PROJECT_BINARY_DIR}/${asset}" COPYONLY)
        foreach(configuration IN LISTS CMAKE_CONFIGURATION_TYPES)
            configure_file("${asset}" "${PROJECT_BINARY_DIR}/${configuration}/${asset}" COPYONLY)
        endforeach()
    endforeach()
    install(TARGETS SOM RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
    install(FILES flow.samples toRecognize.dat DESTINATION "${ads_install_data}/som")
endif()
