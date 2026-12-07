add_library(ads_components STATIC
    ads.qrc
    addruleform.cpp addruleform.h addruleform.ui
    ads_settings_dialog.cpp ads_settings_dialog.h ads_settings_dialog.ui
    alert_table.h
    anomaly_frame.cpp anomaly_frame.h
    flow_alert_view.cpp flow_alert_view.h
    tcp_alert_view.cpp tcp_alert_view.h
    automatic_rule_table.cpp automatic_rule_table.h
    firewall_rules_view.cpp firewall_rules_view.h
    learning_flow_dialog.cpp learning_flow_dialog.h learning_flow_dialog.ui
    learning_tcp_dialog.cpp learning_tcp_dialog.h learning_tcp_dialog.ui
    mainwindow.cpp mainwindow.h mainwindow.ui
    rulesform.cpp rulesform.h rulesform.ui
    rule_table.cpp rule_table.h
)
set_target_properties(ads_components PROPERTIES AUTORCC ON)
target_compile_features(ads_components PUBLIC cxx_std_23)
target_link_libraries(ads_components PUBLIC ads_runtime Qt${QT_VERSION_MAJOR}::Widgets
    PRIVATE Qt${QT_VERSION_MAJOR}::Network ads_policy_messages)
