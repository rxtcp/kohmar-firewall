add_library(pst_model STATIC
    pst_arithpredictor.cpp pst_arithpredictor.h
    pst_builder.cpp pst_builder.h
    pst_common.h
    pst_context.cpp pst_context.h
    pst_node.cpp pst_node.h
    pst_predictor.cpp pst_predictor.h
    pst_samples.cpp pst_samples.h
)
target_compile_features(pst_model PUBLIC cxx_std_23)
target_link_libraries(pst_model PUBLIC Qt${QT_VERSION_MAJOR}::Core)
set_target_properties(pst_model PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_library(pst_dot STATIC pst_dot.cpp pst_dot.h)
target_link_libraries(pst_dot PUBLIC Qt${QT_VERSION_MAJOR}::Core PRIVATE pst_model)
set_target_properties(pst_dot PROPERTIES AUTOMOC OFF AUTOUIC OFF)

add_executable(pst_demo main.cpp)
target_link_libraries(pst_demo PRIVATE pst_model pst_dot)
set_target_properties(pst_demo PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}")
install(TARGETS pst_demo RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES http.samples DESTINATION "${ads_install_data}/pst")
