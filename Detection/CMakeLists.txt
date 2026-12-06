add_library(detection_domain STATIC
    domain/capture_statistics.h
    domain/alert_history.cpp domain/alert_history.h
    domain/detection_input.h
    domain/detector_results.h
    domain/som_view.h
    domain/reaction_target.h
    domain/training_state.cpp domain/training_state.h
    domain/som_training_parameters.h
)
set_target_properties(detection_domain PROPERTIES AUTOMOC OFF AUTOUIC OFF)
target_compile_features(detection_domain PUBLIC cxx_std_17)
target_link_libraries(detection_domain PUBLIC Qt${QT_VERSION_MAJOR}::Core)

add_library(detection_application STATIC
    application/alert_reaction.h
    application/anomaly_processing.cpp application/anomaly_processing.h
    application/detection_port.h
    application/detection_settings.cpp application/detection_settings.h
    application/detector_registry.h
    application/detector_training.cpp application/detector_training.h
)
target_link_libraries(detection_application PUBLIC detection_domain)
set_target_properties(detection_application PROPERTIES AUTOUIC OFF)
