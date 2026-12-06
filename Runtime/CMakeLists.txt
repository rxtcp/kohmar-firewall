add_library(ads_runtime STATIC
    application.cpp application.h compose.h
    compose_adapters.h
    policy_monitoring.cpp policy_monitoring.h
    ../Common/capture_detection.cpp ../Common/capture_detection.h
    ../Common/policy_backend.cpp ../Common/policy_backend.h
)
target_compile_features(ads_runtime PRIVATE cxx_std_23)
target_link_libraries(ads_runtime PUBLIC detection_application policy_application
    PRIVATE alert_reactions packet_capture sqlite_policy netlink_transport ads_data_paths dns_resolution)
set_target_properties(ads_runtime PROPERTIES AUTOUIC OFF)
