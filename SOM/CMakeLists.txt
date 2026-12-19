add_library(som_model STATIC
    som_cell.cpp som_cell.h
    som_sample_file.cpp som_sample_file.h
    som_training_sample.cpp som_training_sample.h
    selforganizedmap.cpp selforganizedmap.h
    training_parameters.cpp training_parameters.h
)
target_compile_features(som_model PUBLIC cxx_std_23)
target_link_libraries(som_model PUBLIC Qt6::Core)
set_target_properties(som_model PROPERTIES AUTOMOC OFF AUTOUIC OFF)

file(RELATIVE_PATH som_demo_data_relative "${CMAKE_INSTALL_FULL_BINDIR}"
    "${CMAKE_INSTALL_FULL_DATADIR}/kohmar-firewall/som")
add_executable(som_demo demo_main.cpp som_demo_session.cpp som_demo_session.h)
target_link_libraries(som_demo PRIVATE som_model)
target_compile_definitions(som_demo PRIVATE SOM_INSTALLED_DATA="${som_demo_data_relative}")
set_target_properties(som_demo PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}" AUTOMOC OFF AUTOUIC OFF)
foreach(asset IN ITEMS flow.samples toRecognize.dat)
    configure_file("${asset}" "${PROJECT_BINARY_DIR}/som-data/${asset}" COPYONLY)
    foreach(configuration IN LISTS CMAKE_CONFIGURATION_TYPES)
        configure_file("${asset}" "${PROJECT_BINARY_DIR}/${configuration}/som-data/${asset}" COPYONLY)
    endforeach()
endforeach()
install(TARGETS som_demo RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES flow.samples toRecognize.dat DESTINATION "${ads_install_data}/som")
