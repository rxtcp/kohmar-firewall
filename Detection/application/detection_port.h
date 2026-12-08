#ifndef ADS_DETECTION_PORT_H
#define ADS_DETECTION_PORT_H

#include "../domain/detection_input.h"
#include "../domain/training_state.h"

#include <QList>
#include <QString>
#include <cstddef>
#include <vector>

namespace detection {
struct TcpTrainingBatch {
  QList<QByteArray> sequences;
  int longest = 0;
};

struct FlowTrainingRecord {
  FlowFeatures features;
  double label;
};

struct FlowTrainingBatch {
  std::vector<FlowTrainingRecord> records;
  bool dropped = false;
};

} // namespace detection

class AlertObservations {
public:
  virtual ~AlertObservations() = default;

  virtual std::optional<DetectorScore> takeTcpScore(DetectorPolicy settings,
                                                    detection::TcpReactionPorts ports) = 0;
  virtual std::optional<DetectorScore> takeFlowScore(DetectorPolicy settings) = 0;
  virtual std::optional<DetectorScore> takeDetectorScore() = 0;
};

class AlertFeedback {
public:
  virtual ~AlertFeedback() = default;

  virtual FlowModelVersion flowVersion() = 0;
  virtual detection::FeedbackFailure saveTcpCorrection(const TcpCorrection &result) = 0;
  virtual detection::FeedbackFailure saveFlowCorrection(const FlowObservation &result) = 0;
  virtual detection::FeedbackFailure saveDetectorFeedback(DetectorId detector, const QByteArray &data) = 0;
  virtual detection::FlowModelReload reloadFlowModel() = 0;
};

class AlertProcessingPort : public AlertObservations, public AlertFeedback {};

class TcpTrainingPort {
public:
  virtual ~TcpTrainingPort() = default;
  virtual void recordTcp(detection::LearnProtocol protocol, bool enabled) = 0;
  virtual detection::TcpTrainingBatch tcpTraining(detection::LearnProtocol protocol) = 0;
  virtual void clearTcpTraining() = 0;
  virtual std::optional<QString> saveTcpTraining(detection::LearnProtocol protocol,
                                                 const QList<QByteArray> &sequences, bool append) = 0;
};

class FlowTrainingPort {
public:
  virtual ~FlowTrainingPort() = default;
  virtual void recordFlow(std::optional<int> label) = 0;
  virtual std::size_t maximumFlowTrainingRecords() const = 0;
  virtual detection::FlowTrainingBatch takeFlowTraining() = 0;
  virtual void clearFlowTraining() = 0;
  virtual std::optional<QString> saveFlowTraining(const std::vector<detection::FlowTrainingRecord> &samples,
                                                  bool append) = 0;
};

class DetectionSettingsPort {
public:
  virtual ~DetectionSettingsPort() = default;
  virtual int maximumFlowWindow() const = 0;
  virtual detection::ActiveSettings readSettings() const = 0;
  virtual detection::SettingsUpdate applySettings(const detection::Settings &settings) = 0;
};

#endif
