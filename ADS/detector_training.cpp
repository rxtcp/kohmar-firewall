#include "detector_training.h"

#include "../Common/ads_paths.h"

#include <QLockFile>
#include <QSaveFile>
#include <QScopeGuard>
#include <QUuid>
#include <algorithm>
#include <utility>

namespace {
bool saveSettings(const QString &path, const QList<QPair<QByteArray, QByteArray>> &values, QString &error) {
  QLockFile lock(path + ".lock");
  if (!lock.tryLock(0)) {
    error = QObject::tr("The settings file is in use.");
    return false;
  }
  QFile input(path);
  QList<QByteArray> lines;
  if (input.exists()) {
    if (input.open(QIODevice::ReadOnly)) {
      while (!input.atEnd()) {
        auto line = input.readLine();
        if (line.isEmpty())
          break;
        lines.append(std::move(line));
      }
    }
    if (input.error() != QFileDevice::NoError) {
      error = input.errorString();
      return false;
    }
  }

  QSet<QByteArray> found;
  int firstSection = lines.size();
  bool global = true;
  for (int i = 0; i < lines.size(); ++i) {
    auto &line = lines[i];
    const auto trimmed = line.trimmed();
    if (trimmed.startsWith('[')) {
      firstSection = std::min(firstSection, i);
      global = trimmed == "[General]";
    }
    const auto separator = line.indexOf('=');
    if (!global || separator <= 0)
      continue;
    const auto key = line.left(separator).trimmed();
    const auto setting =
        std::find_if(values.cbegin(), values.cend(), [&](const auto &value) { return value.first == key; });
    if (setting == values.cend())
      continue;
    auto comment = line.indexOf(';', separator + 1);
    if (comment < 0)
      comment = line.indexOf('#', separator + 1);
    const QByteArray newline = line.endsWith("\r\n") ? QByteArray("\r\n") : QByteArray("\n");
    line = line.left(separator + 1) + setting->second +
           (comment < 0 ? newline : QByteArray(" ") + line.mid(comment));
    if (!line.endsWith('\n'))
      line += newline;
    found.insert(key);
  }
  for (const auto &value : values) {
    if (!found.contains(value.first)) {
      if (firstSection > 0 && !lines.at(firstSection - 1).endsWith('\n'))
        lines[firstSection - 1] += '\n';
      lines.insert(firstSection++, value.first + '=' + value.second + '\n');
    }
  }
  QSaveFile output(path);
  if (output.open(QIODevice::WriteOnly)) {
    for (const auto &line : lines) {
      if (output.write(line) != line.size()) {
        error = output.errorString();
        return false;
      }
    }
    if (output.commit())
      return true;
  }
  error = output.errorString();
  return false;
}
} // namespace

void TcpTraining::start(int protocol) {
  this->protocol = protocol;
  active = true;
  receiver.setIsLearnTcp(true, protocol);
}

void TcpTraining::cancel() {
  if (active) {
    receiver.setIsLearnTcp(false, protocol);
    receiver.clearLearningStrings();
    active = false;
  }
}

TcpTraining::SaveResult TcpTraining::stopAndSave(bool append) {
  active = false;
  receiver.setIsLearnTcp(false, protocol);
  int longest = 0;
  const auto sequences = receiver.getLearningStrings(protocol, &longest);
  if (longest < (append ? 1 : 2))
    return {SaveStatus::Insufficient, {}};

  const auto name = protocol == LEARN_HTTP     ? "http.samples"
                    : protocol == LEARN_FTP    ? "ftp.samples"
                    : protocol == LEARN_SSH    ? "ssh.samples"
                    : protocol == LEARN_HTTPS  ? "https.samples"
                    : protocol == LEARN_TELNET ? "telnet.samples"
                                               : "common.samples";
  const auto epoch = append ? QString() : QUuid::createUuid().toString(QUuid::WithoutBraces);
  QString error;
  if (!Samples::save(AdsPaths::file(name), sequences, append, error, epoch))
    return {SaveStatus::Failed, error};
  receiver.clearLearningStrings();
  return {SaveStatus::Saved, {}};
}

void FlowTraining::start(int label) {
  active = true;
  receiver.setCurFlowAnomaly(label);
  receiver.setIsLearnFlow(true);
}

bool FlowTraining::stop() {
  active = false;
  receiver.setIsLearnFlow(false);
  auto recorded = receiver.getFlowLearningSamplesFromQueue();
  const auto cleanup = qScopeGuard([&] { qDeleteAll(recorded); });
  bool skipped = receiver.droppedFlowLearningSamples() != 0;
  for (auto *&item : recorded) {
    std::unique_ptr<SampleSom> sample(std::exchange(item, nullptr));
    if (samples.size() < SampleSom::maximumTrainingRecords)
      samples.push_back(std::move(sample));
    else
      skipped = true;
  }
  return skipped;
}

void FlowTraining::cancel() {
  if (active) {
    receiver.setIsLearnFlow(false);
    receiver.clearFlowLearningSamples();
    active = false;
  }
}

std::optional<QString> FlowTraining::save(bool append) {
  QList<SampleSom *> borrowed;
  for (const auto &sample : samples)
    borrowed.append(sample.get());
  QString error;
  if (!SampleSom::save(AdsPaths::file("flow.samples"), borrowed, receiver.sampleReferenceWindow(), append,
                       false, error))
    return error;
  samples.clear();
  return std::nullopt;
}

DetectionSettings::DetectionSettings(PacksReceiver &receiver)
    : receiver(receiver), current{receiver.getTcpDepth(),          receiver.getTcpAnomalyLimit(),
                                  receiver.getTcpDropPorts(),      receiver.getTcpGenerateRules(),
                                  receiver.getFlowPacksMaxCount(), receiver.getFlowAnomalyLimit(),
                                  receiver.getFlowGenerateRules(), receiver.trainingParameters()} {}

std::optional<QString> DetectionSettings::apply(const Values &requested, std::function<void(bool)> finished) {
  if (applying())
    return QObject::tr("Settings are already being applied.");
  const auto &training = requested.training;
  const auto inRange = [](auto value, auto min, auto max) { return value >= min && value <= max; };
  if (!inRange(requested.tcpDepth, 2, 6) ||
      !inRange(requested.tcpThreshold, PacksReceiver::minimumTcpThreshold, 100) ||
      !inRange(requested.tcpDropPorts, 1, 3) ||
      !inRange(requested.flowWindow, PacksReceiver::minimumFlowWindow, SampleSom::maximumWindow) ||
      !inRange(requested.flowThreshold, 0, 100) || !inRange(training.tcpFeedback, 0., 99.99) ||
      !inRange(training.somIterations, 20, 1000) || !inRange(training.somRadius, 1, 99) ||
      !inRange(training.somRate, .01, 1.))
    return QObject::tr("The requested settings are out of range.");

  const QList<QPair<QByteArray, QByteArray>> values{
      {"tcp_anomaly_depth", QByteArray::number(requested.tcpDepth)},
      {"tcp_anomaly_limit", QByteArray::number(requested.tcpThreshold)},
      {"tcp_generate_rules", requested.tcpRules ? "true" : "false"},
      {"tcp_drop_ports", QByteArray::number(requested.tcpDropPorts)},
      {"flow_packs_max_count", QByteArray::number(requested.flowWindow)},
      {"flow_min_count_packs_in_conn", QByteArray::number(receiver.getFlowMinCountPacksInConn())},
      {"flow_anomaly_limit", QByteArray::number(requested.flowThreshold)},
      {"flow_generate_rules", requested.flowRules ? "true" : "false"},
      {"tcp_feedback", QByteArray::number(training.tcpFeedback)},
      {"som_iterations", QByteArray::number(training.somIterations)},
      {"som_rate", QByteArray::number(training.somRate)},
      {"som_radius", QByteArray::number(training.somRadius)},
  };
  QString error;
  if (!saveSettings(AdsPaths::file("ads.settings"), values, error))
    return error;

  applyingTask.start(
      this,
      [receiver = &receiver, requested] {
        receiver->applySettings(requested.tcpDepth, requested.flowWindow, requested.training);
        return true;
      },
      [this, requested, finished = std::move(finished)](std::optional<bool> result) {
        if (result.value_or(false)) {
          settingsGuard.wait();
          current = requested;
          settingsGuard.post();
        }
        finished(result.value_or(false));
      });
  return std::nullopt;
}

void reloadFlowModel(PacksReceiver &receiver) {
  runResponsive([&receiver] { receiver.reloadFlowModel(); });
}
