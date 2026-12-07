/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef PACKSRECEIVER_H
#define PACKSRECEIVER_H

#include "../Detection/application/detector_registry.h"
#include "../Detection/domain/capture_statistics.h"
#include "../Detection/domain/training_state.h"
#include "../Platform/qt/StdThread.h"
#include "../SOM/som_training_sample.h"

#include <QList>
#include <cstddef>
#include <memory>

class SelfOrganizedMap;
class AdsPaths;

class PacketReceiver : public StdThread {
  Q_OBJECT
public:
  explicit PacketReceiver(DetectorScorers scorers = {});
  PacketReceiver(DetectorScorers scorers, const AdsPaths &paths);
  ~PacketReceiver() override;
  void start();
  void run();
  void stop();

  void setIsLearnTcp(bool enabled, int protocol);
  bool getIsLearnTcp();
  void setIsLearnFlow(bool enabled);
  bool getIsLearnFlow();

  bool takeTcpObservation(TcpObservation *result);
  bool takeFlowObservation(FlowObservation *result);
  std::optional<DetectorScore> takeDetectorScore();
  std::optional<QString> saveDetectorFeedback(DetectorId detector, const QByteArray &data);
  bool packCanLearned(unsigned int portDest, unsigned int portSrc);
  QList<SomTrainingSample> getFlowLearningSamplesFromQueue();
  QList<QByteArray> getLearningStrings(int protocol, int *maxLength);
  void clearFlowLearningSamples();
  void clearLearningStrings();

  int getTcpDepth();
  int getTcpAnomalyLimit();
  int getTcpDropPorts();
  bool getTcpGenerateRules();

  int flowWindowPacketLimit();
  int getFlowMinCountPacksInConn();
  int getFlowAnomalyLimit();
  bool getFlowGenerateRules();
  void setFlowWindowPacketLimit(int max);
  void setCurFlowAnomaly(double anomaly);

  TrainingParameters trainingParameters() const;
  void applySettings(int depth, int window, const TrainingParameters &parameters);
  detection::ActiveSettings activeSettings() const;
  QString dataFile(const QString &name) const;
  detection::SettingsUpdate applySettings(const detection::Settings &settings,
                                          const std::function<std::optional<QString>()> &save);
  std::optional<QString> saveFlowSamples(const QList<SomTrainingSample> &samples, bool append,
                                         std::optional<FlowModelVersion> correctionVersion = std::nullopt);
  detection::FlowModelReload reloadFlowModel();
  FlowModelVersion currentFlowModelVersion();
  int sampleReferenceWindow() const;
  QString captureError();
  QString flowModelError() const;
  bool retrainPredictor(const QByteArray &sequence, int predictor, const QByteArray &context = {});
  QString tcpModelError() const;
  std::shared_ptr<const SelfOrganizedMap> flowModel() const;
  struct FlowModelSnapshot {
    std::shared_ptr<const SelfOrganizedMap> map;
    FlowModelVersion version;
    detection::Settings settings;
  };
  FlowModelSnapshot flowModelSnapshot() const;
  static constexpr size_t anomalyQueueLimit = 1024;
  static constexpr int maximumRecordedTcpStates = 65536;
  static constexpr int minimumFlowWindow = detection::minimumFlowWindow;
  static constexpr int minimumTcpThreshold = detection::minimumTcpThreshold;
  quint64 droppedAnomalyCount();
  quint64 droppedCaptureCount() const;
  detection::CaptureStatistics captureStatistics() const;
  unsigned droppedFlowLearningSamples() const;

signals:
  void captureFailed(const QString &message);
  void captureRecovered();

private:
  friend class PacketReceiverFixture;
  class Impl;
  std::unique_ptr<Impl> impl;
};

#endif // PACKSRECEIVER_H
