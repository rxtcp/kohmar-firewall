add_library(ads_components STATIC
    widgets/mainwindow.cpp widgets/mainwindow.h widgets/mainwindow.ui
    widgets/experiments/dataset_jobs.cpp
    widgets/experiments/dataset_report.cpp widgets/experiments/dataset_report.h
    widgets/experiments/dataset_view.cpp widgets/experiments/dataset_view.h
    widgets/experiments/performance_report.cpp widgets/experiments/performance_report.h
    widgets/experiments/performance_view.cpp widgets/experiments/performance_view.h
    widgets/experiments/quality_view.cpp widgets/experiments/quality_view.h
    widgets/experiments/experiment_process.cpp widgets/experiments/experiment_process.h
    widgets/experiments/experiments_window.cpp widgets/experiments/experiments_window.h
    widgets/experiments/observation_model.cpp widgets/experiments/observation_model.h
    widgets/experiments/path_dialog.cpp widgets/experiments/path_dialog.h
    widgets/experiments/report_io.cpp widgets/experiments/report_io.h
    widgets/experiments/score_report.cpp widgets/experiments/score_report.h
    widgets/experiments/score_view.cpp widgets/experiments/score_view.h
    widgets/experiments/timeline.cpp widgets/experiments/timeline.h
    widgets/alerts/alert_table.h
    widgets/alerts/anomaly_frame.cpp widgets/alerts/anomaly_frame.h
    widgets/alerts/flow_alert_view.cpp widgets/alerts/flow_alert_view.h
    widgets/alerts/tcp_alert_view.cpp widgets/alerts/tcp_alert_view.h
    widgets/resources/ads.qrc
    widgets/rules/addruleform.cpp widgets/rules/addruleform.h widgets/rules/addruleform.ui
    widgets/rules/automatic_rule_table.cpp widgets/rules/automatic_rule_table.h
    widgets/rules/firewall_rules_view.cpp widgets/rules/firewall_rules_view.h
    widgets/rules/rule_table.cpp widgets/rules/rule_table.h
    widgets/rules/rulesform.cpp widgets/rules/rulesform.h widgets/rules/rulesform.ui
    widgets/settings/ads_settings_dialog.cpp widgets/settings/ads_settings_dialog.h widgets/settings/ads_settings_dialog.ui
    widgets/training/learning_flow_dialog.cpp widgets/training/learning_flow_dialog.h widgets/training/learning_flow_dialog.ui
    widgets/training/learning_tcp_dialog.cpp widgets/training/learning_tcp_dialog.h widgets/training/learning_tcp_dialog.ui
)
set_target_properties(ads_components PROPERTIES
    AUTORCC ON
    AUTOUIC_SEARCH_PATHS "${CMAKE_CURRENT_SOURCE_DIR}/widgets"
)
target_compile_features(ads_components PUBLIC cxx_std_23)
target_compile_definitions(ads_components PRIVATE ADS_INSTALLED_DATA="${ads_data_from_bin}")
target_link_libraries(ads_components PUBLIC ads_runtime Qt${QT_VERSION_MAJOR}::Widgets
    PRIVATE Qt${QT_VERSION_MAJOR}::Network ads_policy_messages)

set(experiment_tools dataset_evaluation.py benchmark_pcap.py)
foreach(script IN LISTS experiment_tools)
    set(tool "${KOHMAR_SOURCE_DIR}/tools/${script}")
    configure_file("${tool}" "${PROJECT_BINARY_DIR}/ads-tools/${script}" COPYONLY)
    foreach(configuration IN LISTS CMAKE_CONFIGURATION_TYPES)
        configure_file("${tool}" "${PROJECT_BINARY_DIR}/${configuration}/ads-tools/${script}" COPYONLY)
    endforeach()
    install(FILES "${tool}" DESTINATION "${ads_install_data}/tools")
endforeach()
