#include "capture_detection.h"

#include "../../Capture/flow_samples.h"
#include "../../Capture/packet_receiver.h"
#include "../../PST/pst_samples.h"
#include "../../SOM/selforganizedmap.h"

#include <QFile>
#include <QLockFile>
#include <QSaveFile>
#include <QScopeGuard>
#include <QSet>
#include <QUuid>
#include <algorithm>
#include <utility>

namespace {
bool writeSettingsFile(const QString &path, const QList<QPair<QByteArray, QByteArray>> &values,
                       QString &error) {
  QLockFile lock(path + ".lock");
  if (!lock.tryLock(0)) {
    error = QStringLiteral("The settings file is in use.");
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
  auto firstSection = lines.size();
  bool global = true;
  for (decltype(lines.size()) i = 0; i < lines.size(); ++i) {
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

std::optional<DetectorScore> CaptureDetection::takeTcpScore(DetectorPolicy settings,
                                                            detection::TcpReactionPorts ports) {
  return capture.takeTcpObservation().transform([settings, ports](TcpObservation &&result) {
    return DetectorScore{DetectorId::Pst,
                         detection::ReactionSource::Tcp,
                         {result.anomaly, {}, detection::reactionTarget(result, ports)},
                         settings,
                         std::move(result)};
  });
}
std::optional<DetectorScore> CaptureDetection::takeFlowScore(DetectorPolicy settings) {
  return capture.takeFlowObservation().transform([settings](FlowObservation &&result) {
    const auto winner = result.winner >= 0 ? std::optional{result.winner} : std::nullopt;
    return DetectorScore{DetectorId::Som,
                         detection::ReactionSource::Flow,
                         {result.anomaly, winner, detection::reactionTarget(result)},
                         settings,
                         std::move(result)};
  });
}
std::optional<DetectorScore> CaptureDetection::takeDetectorScore() { return capture.takeDetectorScore(); }
FlowModelVersion CaptureDetection::flowVersion() { return capture.currentFlowModelVersion(); }
detection::FeedbackFailure CaptureDetection::saveTcpCorrection(const TcpCorrection &result) {
  return capture.saveTcpFeedback(result.states, result.predictor, result.context);
}
detection::FeedbackFailure CaptureDetection::saveFlowCorrection(const FlowObservation &result) {
  const auto sample = makeFlowSample(result);
  return capture.saveFlowSamples({sample}, true, result.modelVersion);
}
detection::FeedbackFailure CaptureDetection::saveDetectorFeedback(DetectorId detector,
                                                                  const QByteArray &data) {
  return capture.saveDetectorFeedback(detector, data);
}
detection::FlowModelReload CaptureDetection::reloadFlowModel() { return capture.reloadFlowModel(); }

detection::SomMap CaptureDetection::somMap() const {
  const auto model = capture.flowModelSnapshot();
  detection::SomMap snapshot;
  snapshot.version = model.version;
  snapshot.settings = model.settings;
  if (!model.map)
    return snapshot;
  snapshot.rows = model.map->getN();
  snapshot.columns = model.map->getM();
  snapshot.cells.reserve(static_cast<std::size_t>(snapshot.rows * snapshot.columns));
  for (int row = 0; row < snapshot.rows; ++row)
    for (int column = 0; column < snapshot.columns; ++column)
      snapshot.cells.push_back(model.map->cell(row, column)->getAnomaly());
  return snapshot;
}

std::optional<detection::SomCellDetails> CaptureDetection::somCell(int row, int column) const {
  const auto model = capture.flowModelSnapshot();
  const auto *cell = model.map ? model.map->cell(row, column) : nullptr;
  if (!cell)
    return std::nullopt;
  detection::SomCellDetails details{model.version, cell->getAnomaly(), {}};
  details.weights.reserve(static_cast<std::size_t>(cell->getDimension()));
  for (int i = 0; i < cell->getDimension(); ++i)
    details.weights.push_back(cell->coefficient(i));
  return details;
}

void CaptureDetection::recordTcp(detection::LearnProtocol protocol, bool enabled) {
  capture.setIsLearnTcp(enabled, protocol);
}
detection::TcpTrainingBatch CaptureDetection::tcpTraining(detection::LearnProtocol protocol) {
  detection::TcpTrainingBatch result;
  result.sequences = capture.getLearningStrings(protocol, &result.longest);
  return result;
}
void CaptureDetection::clearTcpTraining() { capture.clearLearningStrings(); }
std::optional<QString> CaptureDetection::saveTcpTraining(detection::LearnProtocol protocol,
                                                         const QList<QByteArray> &sequences, bool append) {
  const auto epoch = append ? QString() : QUuid::createUuid().toString(QUuid::WithoutBraces);
  QString error;
  if (Samples::save(capture.tcpTrainingFile(protocol), sequences, append, error, epoch))
    return std::nullopt;
  return error;
}

void CaptureDetection::recordFlow(std::optional<int> label) {
  if (label)
    capture.setCurFlowAnomaly(*label);
  capture.setIsLearnFlow(label.has_value());
}

std::size_t CaptureDetection::maximumFlowTrainingRecords() const {
  return SomTrainingSample::maximumTrainingRecords;
}

detection::FlowTrainingBatch CaptureDetection::takeFlowTraining() {
  auto recorded = capture.getFlowLearningSamplesFromQueue();
  detection::FlowTrainingBatch batch;
  batch.dropped = capture.droppedFlowLearningSamples() != 0;
  batch.records.reserve(static_cast<std::size_t>(recorded.size()));
  for (const auto &sample : recorded) {
    std::array<double, 9> coefficients{};
    const auto weights = sample.weights();
    if (weights.size() != 8 && weights.size() != coefficients.size())
      continue;
    std::ranges::copy(weights, coefficients.begin());
    const auto layout =
        weights.size() == 9 ? FlowFeatures::Layout::WithPacketRate : FlowFeatures::Layout::Legacy;
    batch.records.push_back({FlowFeatures(coefficients, layout), sample.getAnomaly()});
  }
  return batch;
}
void CaptureDetection::clearFlowTraining() { capture.clearFlowLearningSamples(); }
std::optional<QString>
CaptureDetection::saveFlowTraining(const std::vector<detection::FlowTrainingRecord> &samples, bool append) {
  if (samples.size() > SomTrainingSample::maximumTrainingRecords)
    return QObject::tr("Training sample exceeds the record limit");
  QList<SomTrainingSample> records;
  records.reserve(static_cast<decltype(records.size())>(samples.size()));
  for (const auto &record : samples) {
    const auto coefficients = record.features.coefficients();
    SomTrainingSample sample(static_cast<int>(coefficients.size()));
    sample.setCoefficients(coefficients);
    sample.setAnomaly(record.label);
    records.append(std::move(sample));
  }
  if (auto failure = capture.saveFlowSamples(records, append))
    return std::move(failure->detail);
  return std::nullopt;
}

int CaptureDetection::maximumFlowWindow() const { return SomTrainingSample::maximumWindow; }

detection::ActiveSettings CaptureDetection::readSettings() const { return capture.activeSettings(); }

std::optional<detection::SettingsWriteError>
CaptureDetection::saveSettings(const detection::Settings &settings) {
  const auto &training = settings.training;
  const QList<QPair<QByteArray, QByteArray>> values{
      {"tcp_anomaly_depth", QByteArray::number(settings.tcpDepth)},
      {"tcp_anomaly_limit", QByteArray::number(settings.tcpThreshold)},
      {"tcp_generate_rules", settings.tcpRules ? "true" : "false"},
      {"tcp_drop_ports", QByteArray::number(std::to_underlying(settings.tcpDropPorts))},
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
  const auto path = capture.dataFile("ads.settings");
  if (!writeSettingsFile(path, values, error))
    return detection::SettingsWriteError{path, std::move(error)};
  return std::nullopt;
}

detection::SettingsUpdate CaptureDetection::applySettings(const detection::Settings &settings) {
  return capture.applySettings(settings, [&] { return saveSettings(settings); });
}
