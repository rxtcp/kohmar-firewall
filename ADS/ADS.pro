#-------------------------------------------------
#
# Project created by QtCreator 2013-04-08T20:07:59
#
#-------------------------------------------------

QT       += core gui sql network

greaterThan(QT_MAJOR_VERSION, 4): QT += widgets

TARGET = ADS
TEMPLATE = app

#INCLUDEPATH += /usr/src/linux-headers-3.5.0-17-generic/include/

SOURCES += widgets/main.cpp\
    cli/policy_cli.cpp \
    messages/policy_message.cpp \
    ../Runtime/data/ads_paths.cpp \
    ../Platform/qt/StdThread.cpp \
        widgets/mainwindow.cpp \
        ../Runtime/application.cpp \
        ../Runtime/policy_monitoring.cpp \
        ../Runtime/adapters/capture_detection.cpp \
    ../Policy/adapters/sqlite/sqlite_policy_store.cpp \
    ../Policy/adapters/netlink/netlink_policy_kernel.cpp \
        ../Policy/application/policy_operations.cpp \
    widgets/rules/rulesform.cpp \
    widgets/rules/rule_table.cpp \
    widgets/rules/addruleform.cpp \
    ../Policy/adapters/dns/dns_resolver.cpp \
    ../Policy/adapters/dns/policy_name_resolver.cpp \
    ../Policy/adapters/netlink/netlinkmanager.cpp \
    ../Policy/adapters/netlink/netlink_codec.cpp \
    ../Policy/adapters/sqlite/sqlite_rule_row.cpp \
    ../Policy/domain/saved_policy.cpp \
    ../Policy/domain/automatic_rule_set.cpp \
    ../Policy/domain/dns_selector.cpp \
    ../Capture/packet_receiver.cpp \
    ../Capture/receiver_capture.cpp \
    ../Capture/capture_transport.cpp \
    ../Capture/receiver_settings.cpp \
    ../Capture/receiver_tcp_models.cpp \
    ../Capture/receiver_tcp_sessions.cpp \
    ../Capture/receiver_flow_model.cpp \
    ../Capture/receiver_flow_window.cpp \
    ../Policy/adapters/sqlite/dbmanager.cpp \
    ../Policy/adapters/sqlite/sqlite_policy_schema.cpp \
    ../PST/pst_node.cpp \
    ../PST/pst_context.cpp \
    ../PST/pst_builder.cpp \
    ../PST/pst_arithpredictor.cpp \
    ../PST/pst_samples.cpp \
    ../PST/pst_predictor.cpp \
    ../SOM/som_cell.cpp \
    ../SOM/som_sample_file.cpp \
    ../SOM/som_training_sample.cpp \
    ../SOM/selforganizedmap.cpp \
    ../SOM/training_parameters.cpp \
    ../Platform/config/ConfigReader.cpp \
    ../Platform/logging/Logger.cpp \
    ../Platform/logging/PrintfLogger.cpp \
    widgets/alerts/anomaly_frame.cpp \
    widgets/settings/ads_settings_dialog.cpp \
    ../Detection/domain/alert_history.cpp \
    ../Detection/domain/training_state.cpp \
    ../Detection/application/anomaly_processing.cpp \
    ../Application/alert_reactions.cpp \
    widgets/alerts/tcp_alert_view.cpp \
    widgets/rules/automatic_rule_table.cpp \
    widgets/rules/firewall_rules_view.cpp \
    ../Policy/application/automatic_rules.cpp \
    ../Detection/application/detector_training.cpp \
    ../Detection/application/detection_settings.cpp \
    widgets/training/learning_tcp_dialog.cpp \
    widgets/training/learning_flow_dialog.cpp \
    widgets/alerts/flow_alert_view.cpp

HEADERS  += widgets/mainwindow.h \
    cli/policy_cli.h \
    messages/policy_message.h \
        ../Runtime/application.h \
        ../Runtime/policy_monitoring.h \
        ../Runtime/compose.h \
    ../Runtime/compose_adapters.h \
        ../Runtime/adapters/capture_detection.h \
        ../Detection/application/detection_port.h \
    ../Detection/application/detector_registry.h \
    ../Policy/adapters/sqlite/sqlite_policy_store.h \
    ../Policy/adapters/netlink/netlink_policy_kernel.h \
        ../Policy/application/policy_ports.h \
        ../Policy/application/policy_operations.h \
    ../Runtime/data/ads_paths.h \
    ../Platform/qt/StdThread.h \
    widgets/rules/rulesform.h \
    widgets/rules/rule_table.h \
    widgets/rules/addruleform.h \
    ../Policy/adapters/dns/dns_resolver.h \
    ../Policy/adapters/dns/policy_name_resolver.h \
    ../Policy/adapters/netlink/netlinkmanager.h \
    ../Policy/adapters/netlink/netlink_codec.h \
    ../Policy/adapters/sqlite/sqlite_rule_row.h \
    ../Policy/domain/saved_policy.h \
    ../Policy/domain/automatic_rule_set.h \
    ../Policy/domain/dns_selector.h \
    ../Policy/domain/rule_commands.h \
    ../Capture/packet_ring.h \
    ../Capture/ip_protocol_names.h \
    ../Capture/packet_receiver.h \
    ../Capture/packet_receiver_impl.h \
    ../Capture/capture_transport.h \
    ../Capture/flow_samples.h \
    ../Detection/domain/detection_input.h \
    ../Detection/domain/capture_statistics.h \
    ../Policy/adapters/sqlite/dbmanager.h \
    ../Policy/adapters/sqlite/sqlite_policy_schema.h \
    ../PST/pst_node.h \
    ../PST/pst_context.h \
    ../PST/pst_builder.h \
    ../PST/pst_arithpredictor.h \
    ../PST/pst_samples.h \
    ../PST/pst_predictor.h \
    ../SOM/som_cell.h \
    ../SOM/som_sample_file.h \
    ../SOM/som_training_sample.h \
    ../SOM/selforganizedmap.h \
    ../Platform/logging/Logger.h \
    ../Platform/logging/PrintfLogger.h \
    ../KernelAbi/ads_abi.h \
    widgets/alerts/anomaly_frame.h \
    widgets/settings/ads_settings_dialog.h \
    ../Detection/domain/alert_history.h \
    ../Detection/domain/detector_results.h \
    ../Detection/domain/som_view.h \
    ../Detection/domain/training_state.h \
    ../SOM/training_parameters.h \
    ../Detection/domain/som_training_parameters.h \
    widgets/alerts/alert_table.h \
    ../Detection/application/anomaly_processing.h \
    ../Detection/application/alert_reaction.h \
    ../Application/alert_correction.h \
    ../Application/alert_reactions.h \
    ../Detection/domain/reaction_target.h \
    widgets/alerts/tcp_alert_view.h \
    widgets/rules/automatic_rule_table.h \
    widgets/rules/firewall_rules_view.h \
    ../Policy/application/automatic_rules.h \
    ../Policy/application/automatic_policy.h \
    ../Platform/qt/background_task.h \
    ../Detection/application/detector_training.h \
    ../Detection/application/detection_settings.h \
    widgets/training/learning_tcp_dialog.h \
    widgets/training/learning_flow_dialog.h \
    widgets/alerts/flow_alert_view.h

FORMS    += widgets/mainwindow.ui \
    widgets/rules/rulesform.ui \
    widgets/rules/addruleform.ui \
    widgets/settings/ads_settings_dialog.ui \
    widgets/training/learning_tcp_dialog.ui \
    widgets/training/learning_flow_dialog.ui

QMAKE_CXXFLAGS = -g
QMAKE_CXXFLAGS += -std=c++23
QMAKE_CFLAGS = -g

SOURCES += widgets/experiments/dataset_jobs.cpp \
    widgets/experiments/dataset_report.cpp \
    widgets/experiments/dataset_view.cpp \
    widgets/experiments/performance_report.cpp \
    widgets/experiments/performance_view.cpp \
    widgets/experiments/quality_view.cpp
HEADERS += widgets/experiments/dataset_report.h \
    widgets/experiments/dataset_view.h \
    widgets/experiments/performance_report.h \
    widgets/experiments/performance_view.h \
    widgets/experiments/quality_view.h

SOURCES += widgets/experiments/experiment_process.cpp \
    widgets/experiments/experiments_window.cpp \
    widgets/experiments/observation_model.cpp \
    widgets/experiments/path_dialog.cpp \
    widgets/experiments/report_io.cpp \
    widgets/experiments/score_report.cpp \
    widgets/experiments/score_view.cpp \
    widgets/experiments/timeline.cpp
HEADERS += widgets/experiments/experiment_process.h \
    widgets/experiments/experiments_window.h \
    widgets/experiments/observation_model.h \
    widgets/experiments/path_dialog.h \
    widgets/experiments/report_io.h \
    widgets/experiments/score_report.h \
    widgets/experiments/score_view.h \
    widgets/experiments/timeline.h

RESOURCES += widgets/resources/ads.qrc

ads_data.files = $$PWD/assets/ads.settings $$PWD/assets/readerd.conf $$files($$PWD/assets/*.samples) $$PWD/assets/db_firewall.sqlite
ads_data.path = $$OUT_PWD/ads-data
COPIES += ads_data


#QMAKE_CXXFLAGS = -I/usr/src/linux-headers-3.5.0-17-generic/include/
#QMAKE_CFLAGS = -I/usr/src/linux-headers-3.5.0-17-generic/include/

OTHER_FILES += \
    assets/http.samples \
    assets/https.samples \
    assets/ftp.samples \
    assets/ssh.samples \
    assets/telnet.samples \
    assets/common.samples \
    assets/flow.samples \
    assets/ads.settings

ads_tools.files = $$PWD/../tools/dataset_evaluation.py $$PWD/../tools/benchmark_pcap.py
ads_tools.path = $$OUT_PWD/ads-tools
COPIES += ads_tools
