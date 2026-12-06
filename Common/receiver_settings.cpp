#include "packet_receiver_impl.h"
#include "ads_paths.h"
#include "../SOM/training_parameters.h"

#include <QSettings>

void PacketReceiver::Impl::loadSettings() {
  QSettings settings(AdsPaths::file("ads.settings"), QSettings::IniFormat);
  const auto readInt = [&settings](const char *key, int &value, int low, int high) {
    bool ok = false;
    const int parsed = settings.value(key).toInt(&ok);
    if (ok && parsed >= low && parsed <= high)
      value = parsed;
  };
  const auto readBool = [&settings](const char *key, bool &value) {
    const QString parsed = settings.value(key).toString();
    if (parsed == "true" || parsed == "false")
      value = parsed == "true";
  };
  static_cast<SomTrainingParameters &>(training) = readSomTrainingParameters(settings);
  const auto readDouble = [&settings](const char *key, double &value, double low, double high) {
    bool ok = false;
    const double input = settings.value(key).toDouble(&ok);
    if (ok && input >= low && input <= high)
      value = input;
  };
  readDouble("tcp_feedback", training.tcpFeedback, 0., 99.99);
  readInt("tcp_anomaly_depth", states_count, 2, 6);
  readInt("tcp_anomaly_limit", tcp_anomaly_limit, minimumTcpThreshold, 100);
  readInt("tcp_drop_ports", tcp_drop_ports, 1, 3);
  readBool("tcp_generate_rules", tcp_generate_rules);
  readInt("flow_packs_max_count", flow_packs_max_count, minimumFlowWindow, SomTrainingSample::maximumWindow);
  readInt("flow_min_count_packs_in_conn", flow_min_count_packs_in_conn, 0, 20);
  readInt("flow_anomaly_limit", flow_anomaly_limit, 0, 100);
  readBool("flow_generate_rules", flow_generate_rules);
}
