#ifndef ADS_CAPTURE_DETECTION_H
#define ADS_CAPTURE_DETECTION_H

#include "../../Detection/application/detection_port.h"
#include "../../Detection/domain/som_view.h"

class PacketReceiver;

class CaptureDetection final : public AlertProcessingPort,
                               public TcpTrainingPort,
                               public FlowTrainingPort,
                               public DetectionSettingsPort {
public:
  explicit CaptureDetection(PacketReceiver &capture) : capture(capture) {}

  std::optional<DetectorScore> takeTcpScore(DetectorPolicy settings,
                                            detection::TcpReactionPorts ports) override;
  std::optional<DetectorScore> takeFlowScore(DetectorPolicy settings) override;
  std::optional<DetectorScore> takeDetectorScore() override;
  FlowModelVersion flowVersion() override;
  detection::FeedbackFailure saveTcpCorrection(const TcpCorrection &result) override;
  detection::FeedbackFailure saveFlowCorrection(const FlowObservation &result) override;
  detection::FeedbackFailure saveDetectorFeedback(DetectorId detector, const QByteArray &data) override;
  detection::FlowModelReload reloadFlowModel() override;
  detection::SomMap somMap() const;
  std::optional<detection::SomCellDetails> somCell(int row, int column) const;

  void recordTcp(detection::LearnProtocol protocol, bool enabled) override;
  detection::TcpTrainingBatch tcpTraining(detection::LearnProtocol protocol) override;
  void clearTcpTraining() override;
  std::optional<QString> saveTcpTraining(detection::LearnProtocol protocol,
                                         const QList<QByteArray> &sequences, bool append) override;

  void recordFlow(std::optional<int> label) override;
  std::size_t maximumFlowTrainingRecords() const override;
  detection::FlowTrainingBatch takeFlowTraining() override;
  void clearFlowTraining() override;
  std::optional<QString> saveFlowTraining(const std::vector<detection::FlowTrainingRecord> &samples,
                                          bool append) override;

  int maximumFlowWindow() const override;
  detection::ActiveSettings readSettings() const override;
  detection::SettingsUpdate applySettings(const detection::Settings &settings) override;

private:
  std::optional<detection::SettingsWriteError> saveSettings(const detection::Settings &settings);
  PacketReceiver &capture;
};

#endif
