add_library(ads_runtime STATIC
    application.cpp application.h compose.h
    compose_adapters.h
    policy_monitoring.cpp policy_monitoring.h
    adapters/capture_detection.cpp adapters/capture_detection.h adapters/capture_scores.h
)
target_compile_features(ads_runtime PRIVATE cxx_std_23)
target_link_libraries(ads_runtime PUBLIC detection_application policy_application
    PRIVATE alert_reactions packet_capture sqlite_policy netlink_transport ads_data_paths dns_resolution)
set_target_properties(ads_runtime PROPERTIES AUTOUIC OFF)

if(KOHMAR_BUILD_EVAL)
    add_library(ads_evaluation STATIC capture_evaluation.cpp capture_evaluation.h)
    target_link_libraries(ads_evaluation PUBLIC packet_replay)
    set_target_properties(ads_evaluation PROPERTIES AUTOMOC OFF AUTOUIC OFF)
endif()
