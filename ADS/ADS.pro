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

SOURCES += main.cpp\
    policy_cli.cpp \
    policy_message.cpp \
    ../Runtime/data/ads_paths.cpp \
    ../Platform/qt/StdThread.cpp \
        mainwindow.cpp \
        ../Runtime/application.cpp \
        ../Runtime/policy_monitoring.cpp \
        ../Runtime/adapters/capture_detection.cpp \
    ../Policy/adapters/sqlite/sqlite_policy_store.cpp \
    ../Policy/adapters/netlink/netlink_policy_kernel.cpp \
        ../Policy/application/policy_operations.cpp \
    rulesform.cpp \
    rule_table.cpp \
    addruleform.cpp \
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
    anomaly_frame.cpp \
    ads_settings_dialog.cpp \
    ../Detection/domain/alert_history.cpp \
    ../Detection/domain/training_state.cpp \
    ../Detection/application/anomaly_processing.cpp \
    ../Application/alert_reactions.cpp \
    tcp_alert_view.cpp \
    automatic_rule_table.cpp \
    firewall_rules_view.cpp \
    ../Policy/application/automatic_rules.cpp \
    ../Detection/application/detector_training.cpp \
    ../Detection/application/detection_settings.cpp \
    learning_tcp_dialog.cpp \
    learning_flow_dialog.cpp \
    flow_alert_view.cpp

HEADERS  += mainwindow.h \
    policy_cli.h \
    policy_message.h \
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
    rulesform.h \
    rule_table.h \
    addruleform.h \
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
    ../PST/pst_common.h \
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
    anomaly_frame.h \
    ads_settings_dialog.h \
    ../Detection/domain/alert_history.h \
    ../Detection/domain/detector_results.h \
    ../Detection/domain/som_view.h \
    ../Detection/domain/training_state.h \
    ../SOM/training_parameters.h \
    ../Detection/domain/som_training_parameters.h \
    alert_table.h \
    ../Detection/application/anomaly_processing.h \
    ../Detection/application/alert_reaction.h \
    ../Application/alert_correction.h \
    ../Application/alert_reactions.h \
    ../Detection/domain/reaction_target.h \
    tcp_alert_view.h \
    automatic_rule_table.h \
    firewall_rules_view.h \
    ../Policy/application/automatic_rules.h \
    ../Policy/application/automatic_policy.h \
    ../Platform/qt/background_task.h \
    ../Detection/application/detector_training.h \
    ../Detection/application/detection_settings.h \
    learning_tcp_dialog.h \
    learning_flow_dialog.h \
    flow_alert_view.h

FORMS    += mainwindow.ui \
    rulesform.ui \
    addruleform.ui \
    ads_settings_dialog.ui \
    learning_tcp_dialog.ui \
    learning_flow_dialog.ui

QMAKE_CXXFLAGS = -g
QMAKE_CXXFLAGS += -std=c++23
QMAKE_CFLAGS = -g

RESOURCES += ads.qrc

ads_data.files = $$PWD/ads.settings $$PWD/readerd.conf $$files($$PWD/*.samples) $$PWD/assets/db_firewall.sqlite
ads_data.path = $$OUT_PWD/ads-data
COPIES += ads_data


#QMAKE_CXXFLAGS = -I/usr/src/linux-headers-3.5.0-17-generic/include/
#QMAKE_CFLAGS = -I/usr/src/linux-headers-3.5.0-17-generic/include/

OTHER_FILES += \
    http.samples \
    https.samples \
    ftp.samples \
    ssh.samples \
    telnet.samples \
    common.samples \
    flow.samples \
    ads.settings
