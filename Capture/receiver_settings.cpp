#include "packet_receiver_impl.h"
#include "../SOM/training_parameters.h"

#include <QSettings>

void PacketReceiver::Impl::loadSettings() {
  using namespace detection;
  QSettings settings(dataFiles.value("ads.settings"), QSettings::IniFormat);
  const auto invalid = [&](const char *key) {
    if (settings.contains(key))
      qWarning().noquote() << settings.fileName() << "Invalid setting" << key;
  };
  const auto readInt = [&](const char *key, int &value, SettingRange<int> range) {
    bool ok = false;
    const int parsed = settings.value(key).toInt(&ok);
    if (ok && range.contains(parsed))
      value = parsed;
    else
      invalid(key);
  };
  const auto readBool = [&](const char *key, bool &value) {
    const QString parsed = settings.value(key).toString();
    if (parsed == "true" || parsed == "false")
      value = parsed == "true";
    else
      invalid(key);
  };
  static_cast<SomTrainingParameters &>(training) = readSomTrainingParameters(settings);
  bool feedbackValid = false;
  const double feedback = settings.value("tcp_feedback").toDouble(&feedbackValid);
  if (feedbackValid && tcpFeedbackRange.contains(feedback))
    training.tcpFeedback = feedback;
  else
    invalid("tcp_feedback");
  readInt("tcp_anomaly_depth", states_count, tcpDepthRange);
  readInt("tcp_anomaly_limit", tcp_anomaly_limit, {minimumTcpThreshold, 100});
  bool portsParsed = false;
  const int ports = settings.value("tcp_drop_ports").toInt(&portsParsed);
  if (portsParsed && SettingRange<int>{std::to_underlying(TcpReactionPorts::Any),
                                       std::to_underlying(TcpReactionPorts::Destination)}
                         .contains(ports))
    tcp_drop_ports = static_cast<TcpReactionPorts>(ports);
  else
    invalid("tcp_drop_ports");
  readBool("tcp_generate_rules", tcp_generate_rules);
  readInt("flow_packs_max_count", flow_packs_max_count,
          {minimumFlowWindow, SomTrainingSample::maximumWindow});
  readInt("flow_min_count_packs_in_conn", flow_min_count_packs_in_conn, {0, 20});
  readInt("flow_anomaly_limit", flow_anomaly_limit, flowThresholdRange);
  readBool("flow_generate_rules", flow_generate_rules);
  if (settings.status() != QSettings::NoError)
    settingsReadError = QStringLiteral("Cannot parse %1").arg(settings.fileName());
}
