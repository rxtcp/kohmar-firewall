add_library(ads_components STATIC
    widgets/mainwindow.cpp widgets/mainwindow.h widgets/mainwindow.ui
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
target_link_libraries(ads_components PUBLIC ads_runtime Qt${QT_VERSION_MAJOR}::Widgets
    PRIVATE Qt${QT_VERSION_MAJOR}::Network ads_policy_messages)
