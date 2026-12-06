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
    ../Common/ads_paths.cpp \
    ../Common/utils/StdThread.cpp \
        mainwindow.cpp \
        ../Runtime/application.cpp \
        ../Runtime/policy_monitoring.cpp \
        ../Common/capture_detection.cpp \
        ../Common/policy_backend.cpp \
        ../Policy/application/policy_operations.cpp \
    rulesform.cpp \
    rule_table.cpp \
    addruleform.cpp \
    ../Common/dns_resolver.cpp \
    ../Common/policy_name_resolver.cpp \
    ../Common/netlinkmanager.cpp \
    ../Common/netlink_codec.cpp \
    ../Common/sqlite_rule_row.cpp \
    ../Policy/domain/saved_policy.cpp \
    ../Policy/domain/automatic_rule_set.cpp \
    ../Policy/domain/dns_selector.cpp \
    ../Common/packet_receiver.cpp \
    ../Common/receiver_capture.cpp \
    ../Common/receiver_settings.cpp \
    ../Common/receiver_tcp_models.cpp \
    ../Common/receiver_tcp_sessions.cpp \
    ../Common/receiver_flow_model.cpp \
    ../Common/receiver_flow_window.cpp \
    ../Common/dbmanager.cpp \
    ../Common/sqlite_policy_schema.cpp \
    ../PST/pst_node.cpp \
    ../PST/pst_dot.cpp \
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
    ../Common/utils/ConfigReader.cpp \
    ../Common/utils/DaemonService.cpp \
    ../Common/utils/NullLogger.cpp \
    ../Common/utils/LowLevelThread.cpp \
    ../Common/utils/LowLevelSocket.cpp \
    ../Common/utils/Logger.cpp \
    ../Common/utils/Service.cpp \
    ../Common/utils/Semaphore.cpp \
    ../Common/utils/PrintfLogger.cpp \
    ../Common/utils/PosixThread.cpp \
    ../Common/utils/Pool.cpp \
    ../Common/utils/PlatformFactory.cpp \
    ../Common/utils/service_pid_files.cpp \
    ../Common/utils/UnixSemaphore.cpp \
    ../Common/utils/UnixLowLevelSocket.cpp \
    ../Common/utils/Thread.cpp \
    ../Common/utils/SyslogLogger.cpp \
    ../Common/utils/SocketSignal.cpp \
    ../Common/utils/Signal.cpp \
    ../Common/ConnectionTree.cpp \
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
        ../Runtime/application.h \
        ../Runtime/policy_monitoring.h \
        ../Runtime/compose.h \
    ../Runtime/compose_adapters.h \
        ../Common/capture_detection.h \
        ../Detection/application/detection_port.h \
    ../Detection/application/detector_registry.h \
        ../Common/policy_backend.h \
        ../Policy/application/policy_ports.h \
        ../Policy/application/policy_operations.h \
    ../Common/ads_paths.h \
    ../Common/utils/StdThread.h \
    rulesform.h \
    rule_table.h \
    addruleform.h \
    ../Common/dns_resolver.h \
    ../Common/policy_name_resolver.h \
    ../Common/netlinkmanager.h \
    ../Common/netlink_codec.h \
    ../Common/sqlite_rule_row.h \
    ../Policy/domain/saved_policy.h \
    ../Policy/domain/automatic_rule_set.h \
    ../Policy/domain/dns_selector.h \
    ../Policy/domain/rule_commands.h \
    ../Common/packet_ring.h \
    ../Common/utils/ip_protocol_names.h \
    ../Common/packet_receiver.h \
    ../Common/packet_receiver_impl.h \
    ../Common/flow_samples.h \
    ../Detection/domain/detection_input.h \
    ../Detection/domain/capture_statistics.h \
    ../Common/dbmanager.h \
    ../Common/sqlite_policy_schema.h \
    ../PST/pst_node.h \
    ../PST/pst_dot.h \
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
    ../Common/utils/DaemonService.h \
    ../Common/utils/NullLogger.h \
    ../Common/utils/LowLevelThread.h \
    ../Common/utils/LowLevelSocket.h \
    ../Common/utils/Logger.h \
    ../Common/utils/Service.h \
    ../Common/utils/Semaphore.h \
    ../Common/utils/PrintfLogger.h \
    ../Common/utils/PosixThread.h \
    ../Common/utils/Pool.h \
    ../Common/utils/PlatformFactory.h \
    ../Common/utils/service_pid_files.h \
    ../Common/utils/UnixSemaphore.h \
    ../Common/utils/UnixLowLevelSocket.h \
    ../Common/utils/Thread.h \
    ../Common/utils/SyslogLogger.h \
    ../Common/utils/SocketSignal.h \
    ../Common/utils/Signal.h \
    ../Common/ConnectionTree.h \
    ../Common/structs.h \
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
    ../Common/utils/background_task.h \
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

ads_data.files = $$PWD/ads.settings $$PWD/readerd.conf $$PWD/icon.png $$files($$PWD/*.samples) $$PWD/../Common/db_firewall.sqlite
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
