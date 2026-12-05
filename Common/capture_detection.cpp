#include "capture_detection.h"

#include "ads_paths.h"
#include "packsreceiver.h"

#include <QLockFile>
#include <QSaveFile>
#include <QScopeGuard>
#include <QUuid>
#include <algorithm>
#include <utility>

namespace {
bool writeSettingsFile(const QString &path, const QList<QPair<QByteArray, QByteArray>> &values,
                       QString &error) {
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
std::optional<QString> writeFlowSamples(const QList<SampleSom *> &samples, int window, bool append,
                                        bool feedback) {
  QString error;
  if (SampleSom::save(AdsPaths::file("flow.samples"), samples, window, append, feedback, error))
    return std::nullopt;
  return error;
}
} // namespace

std::optional<AnomalyNodeTCP> CaptureDetection::takeTcpScore() {
  AnomalyNodeTCP result;
  if (!capture.getTcpAnomalyFromQueue(&result))
    return std::nullopt;
  return result;
}
std::optional<AnomalyNodeFlow> CaptureDetection::takeFlowScore() {
  AnomalyNodeFlow result;
  if (!capture.getFlowAnomalyFromQueue(&result))
    return std::nullopt;
  return result;
}
std::optional<DetectorScore> CaptureDetection::takeDetectorScore() { return capture.takeDetectorScore(); }
FlowModelVersion CaptureDetection::flowVersion() { return capture.currentFlowModelVersion(); }
int CaptureDetection::referenceWindow() const { return capture.sampleReferenceWindow(); }
bool CaptureDetection::saveTcpCorrection(const TcpCorrection &result) {
  return capture.retrainPredictor(result.states, result.predictor, result.context);
}
std::optional<QString> CaptureDetection::saveFlowCorrection(const AnomalyNodeFlow &result, int window) {
  const auto sample = makeFlowSample(result);
  return writeFlowSamples({sample.get()}, window, true, true);
}
std::optional<QString> CaptureDetection::saveDetectorFeedback(DetectorId detector, const QByteArray &data) {
  return capture.saveDetectorFeedback(detector, data);
}
void CaptureDetection::reloadFlowModel() { capture.reloadFlowModel(); }

detection::SomMap CaptureDetection::somMap() const {
  const auto model = capture.flowModelSnapshot();
  detection::SomMap snapshot;
  snapshot.version = model.version;
  if (!model.map)
    return snapshot;
  snapshot.rows = model.map->getN();
  snapshot.columns = model.map->getM();
  snapshot.cells.reserve(snapshot.rows * snapshot.columns);
  for (int row = 0; row < snapshot.rows; ++row)
    for (int column = 0; column < snapshot.columns; ++column)
      snapshot.cells.push_back(model.map->getNeuron(row, column)->getAnomaly());
  return snapshot;
}

std::optional<detection::SomCellDetails> CaptureDetection::somCell(int row, int column) const {
  const auto model = capture.flowModelSnapshot();
  const auto *cell = model.map ? model.map->getNeuron(row, column) : nullptr;
  if (!cell)
    return std::nullopt;
  detection::SomCellDetails details{model.version, cell->getAnomaly(), {}};
  details.weights.reserve(cell->getDimension());
  for (int i = 0; i < cell->getDimension(); ++i)
    details.weights.push_back(cell->getKoeff(i));
  return details;
}

void CaptureDetection::recordTcp(int protocol, bool enabled) { capture.setIsLearnTcp(enabled, protocol); }
detection::TcpTrainingBatch CaptureDetection::tcpTraining(int protocol) {
  detection::TcpTrainingBatch result;
  result.sequences = capture.getLearningStrings(protocol, &result.longest);
  return result;
}
void CaptureDetection::clearTcpTraining() { capture.clearLearningStrings(); }
std::optional<QString> CaptureDetection::saveTcpTraining(int protocol, const QList<QByteArray> &sequences,
                                                         bool append) {
  const auto name = protocol == LEARN_HTTP     ? "http.samples"
                    : protocol == LEARN_FTP    ? "ftp.samples"
                    : protocol == LEARN_SSH    ? "ssh.samples"
                    : protocol == LEARN_HTTPS  ? "https.samples"
                    : protocol == LEARN_TELNET ? "telnet.samples"
                                               : "common.samples";
  const auto epoch = append ? QString() : QUuid::createUuid().toString(QUuid::WithoutBraces);
  QString error;
  if (Samples::save(AdsPaths::file(name), sequences, append, error, epoch))
    return std::nullopt;
  return error;
}

void CaptureDetection::recordFlow(std::optional<int> label) {
  if (label)
    capture.setCurFlowAnomaly(*label);
  capture.setIsLearnFlow(label.has_value());
}

std::size_t CaptureDetection::maximumFlowTrainingRecords() const { return SampleSom::maximumTrainingRecords; }

detection::FlowTrainingBatch CaptureDetection::takeFlowTraining() {
  auto recorded = capture.getFlowLearningSamplesFromQueue();
  const auto cleanup = qScopeGuard([&] { qDeleteAll(recorded); });
  detection::FlowTrainingBatch batch;
  batch.dropped = capture.droppedFlowLearningSamples() != 0;
  batch.records.reserve(recorded.size());
  for (const auto *sample : recorded) {
    FlowFeatures features{{}, sample->getDimension()};
    for (int i = 0; i < std::min(features.dimension, int(features.values.size())); ++i)
      features.values[i] = sample->getKoeff(i);
    batch.records.push_back({features, sample->getAnomaly()});
  }
  return batch;
}
void CaptureDetection::clearFlowTraining() { capture.clearFlowLearningSamples(); }
std::optional<QString>
CaptureDetection::saveFlowTraining(const std::vector<detection::FlowTrainingRecord> &samples, bool append) {
  std::vector<std::unique_ptr<SampleSom>> owned;
  owned.reserve(samples.size());
  QList<SampleSom *> borrowed;
  borrowed.reserve(samples.size());
  for (const auto &record : samples) {
    const auto &features = record.features;
    if (features.dimension != 8 && features.dimension != 9)
      return QObject::tr("Invalid training vector");
    auto sample = std::make_unique<SampleSom>(features.dimension);
    sample->setKoeffs(features.values.data(), features.dimension);
    sample->setAnomaly(record.label);
    borrowed.append(sample.get());
    owned.push_back(std::move(sample));
  }
  return writeFlowSamples(borrowed, referenceWindow(), append, false);
}

int CaptureDetection::maximumFlowWindow() const { return SampleSom::maximumWindow; }

detection::Settings CaptureDetection::readSettings() {
  return {capture.getTcpDepth(),          capture.getTcpAnomalyLimit(),   capture.getTcpDropPorts(),
          capture.getTcpGenerateRules(),  capture.getFlowPacksMaxCount(), capture.getFlowAnomalyLimit(),
          capture.getFlowGenerateRules(), capture.trainingParameters()};
}

std::optional<QString> CaptureDetection::saveSettings(const detection::Settings &settings) {
  const auto &training = settings.training;
  const QList<QPair<QByteArray, QByteArray>> values{
      {"tcp_anomaly_depth", QByteArray::number(settings.tcpDepth)},
      {"tcp_anomaly_limit", QByteArray::number(settings.tcpThreshold)},
      {"tcp_generate_rules", settings.tcpRules ? "true" : "false"},
      {"tcp_drop_ports", QByteArray::number(settings.tcpDropPorts)},
      {"flow_packs_max_count", QByteArray::number(settings.flowWindow)},
      {"flow_min_count_packs_in_conn", QByteArray::number(capture.getFlowMinCountPacksInConn())},
      {"flow_anomaly_limit", QByteArray::number(settings.flowThreshold)},
      {"flow_generate_rules", settings.flowRules ? "true" : "false"},
      {"tcp_feedback", QByteArray::number(training.tcpFeedback)},
      {"som_iterations", QByteArray::number(training.somIterations)},
      {"som_rate", QByteArray::number(training.somRate)},
      {"som_radius", QByteArray::number(training.somRadius)},
  };
  QString error;
  if (!writeSettingsFile(AdsPaths::file("ads.settings"), values, error))
    return error;
  return std::nullopt;
}

void CaptureDetection::applySettings(const detection::Settings &settings) {
  capture.applySettings(settings.tcpDepth, settings.flowWindow, settings.training);
}
