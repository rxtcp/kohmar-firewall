#ifndef ADS_CAPTURE_DETECTION_H
#define ADS_CAPTURE_DETECTION_H

#include "../Detection/application/detection_port.h"
#include "../Detection/domain/som_view.h"

class PacksReceiver;

class CaptureDetection final : public AlertProcessingPort,
                               public TcpTrainingPort,
                               public FlowTrainingPort,
                               public DetectionSettingsPort {
public:
  explicit CaptureDetection(PacksReceiver &capture) : capture(capture) {}

  std::optional<AnomalyNodeTCP> takeTcpScore() override;
  std::optional<AnomalyNodeFlow> takeFlowScore() override;
  std::optional<DetectorScore> takeDetectorScore() override;
  FlowModelVersion flowVersion() override;
  int referenceWindow() const override;
  bool saveTcpCorrection(const TcpCorrection &result) override;
  std::optional<QString> saveFlowCorrection(const AnomalyNodeFlow &result, int window) override;
  std::optional<QString> saveDetectorFeedback(DetectorId detector, const QByteArray &data) override;
  void reloadFlowModel() override;
  detection::SomMap somMap() const;
  std::optional<detection::SomCellDetails> somCell(int row, int column) const;

  void recordTcp(int protocol, bool enabled) override;
  detection::TcpTrainingBatch tcpTraining(int protocol) override;
  void clearTcpTraining() override;
  std::optional<QString> saveTcpTraining(int protocol, const QList<QByteArray> &sequences,
                                         bool append) override;

  void recordFlow(std::optional<int> label) override;
  std::size_t maximumFlowTrainingRecords() const override;
  detection::FlowTrainingBatch takeFlowTraining() override;
  void clearFlowTraining() override;
  std::optional<QString> saveFlowTraining(const std::vector<detection::FlowTrainingRecord> &samples,
                                          bool append) override;

  int maximumFlowWindow() const override;
  detection::Settings readSettings() override;
  std::optional<QString> saveSettings(const detection::Settings &settings) override;
  void applySettings(const detection::Settings &settings) override;

private:
  PacksReceiver &capture;
};

#endif
