#include "compose.h"
#include "policy_monitoring.h"

#include "../Application/alert_reactions.h"
#include "../Common/capture_detection.h"

#include "../Common/netlinkmanager.h"
#include "../Common/packsreceiver.h"
#include "../Common/policy_backend.h"

#include <QTimer>
#include <utility>

namespace {
class RuntimeApplication final : public AdsApplication {
public:
  RuntimeApplication(std::unique_ptr<PacksReceiver> capture, std::unique_ptr<NetLinkManager> kernel);
  RuntimeApplication(PacksReceiver &capture, NetLinkManager *kernel);
  ~RuntimeApplication() override;

  void startCapture() override;
  void setPolicyRefreshGuard(std::function<bool()> canRefresh) override {
    policyMonitoring.setRefreshGuard(std::move(canRefresh));
  }
  void startMonitoring() override;
  void stop() override;

  void pollTcp() override;
  void pollFlow() override;
  bool correctionPending() const override { return processing.correctionPending(); }
  void correct(AlertId id, std::function<void(const AlertCorrectionResult &)> finished,
               const std::function<void()> &flowModelReloaded) override;

  DetectionSettings &settings() override { return detectionSettings; }
  TcpTraining tcpTraining() override { return TcpTraining(detectors); }
  FlowTraining flowTraining() override { return FlowTraining(detectors); }
  detection::SomMap somMap() const override;
  std::optional<detection::SomCellDetails> somCell(int row, int column) const override;
  QString flowModelError() const override;
  QString tcpModelError() const override;
  QString captureError() const override;
  quint64 droppedAnomalyCount() const override;
  quint64 droppedCaptureCount() const override;
  std::vector<AlertHistory::Alert> alertHistory(DetectorId detector) const override;

  InitialPolicy initializePolicy() override { return policyMonitoring.initialize(); }
  PolicyOperations &policyOperations() override { return policy; }
  AutomaticRules &automaticPolicy() override { return automaticRules; }
  bool policyRefreshActive() const override { return policyMonitoring.refreshActive(); }
  void markPolicyPending() override { policyMonitoring.markPending(); }
  void synchronizePolicy(bool refreshNames) override { policyMonitoring.synchronizePolicy(refreshNames); }
  void refreshFirewallStatus() override { policyMonitoring.refreshFirewallStatus(); }
  bool setFiltering(bool enabled) override { return policyMonitoring.setFiltering(enabled); }

private:
  RuntimeApplication(PacksReceiver &capture, std::shared_ptr<const PolicyKernel> kernel);

  std::unique_ptr<PacksReceiver> captureOwner;
  std::unique_ptr<NetLinkManager> kernelOwner;
  PacksReceiver &receiver;
  CaptureDetection detectors;
  PolicyOperations policy;
  AutomaticRules automaticRules;
  PolicyMonitoring policyMonitoring;
  AlertReactions reactions;
  AnomalyProcessing processing;
  DetectionSettings detectionSettings;
  QTimer tcpTimer;
  QTimer flowTimer;
  std::optional<int> somWinner;
  FlowModelVersion winnerVersion = FlowModelVersion::Unknown;
  bool monitoring = false;
  bool stopped = false;
};

RuntimeApplication::RuntimeApplication(std::unique_ptr<PacksReceiver> capture,
                                       std::unique_ptr<NetLinkManager> kernel)
    : RuntimeApplication(*capture, kernel.get()) {
  captureOwner = std::move(capture);
  kernelOwner = std::move(kernel);
}

RuntimeApplication::RuntimeApplication(PacksReceiver &capture, NetLinkManager *kernel)
    : RuntimeApplication(capture, bindPolicyKernel(kernel)) {}

RuntimeApplication::RuntimeApplication(PacksReceiver &capture, std::shared_ptr<const PolicyKernel> kernel)
    : receiver(capture), detectors(capture), policy(sqlitePolicyStore(), kernel),
      automaticRules(std::move(kernel)), policyMonitoring(*this, policy, automaticRules),
      reactions(automaticRules),
      processing(detectors, &reactions,
                 {[this](const DetectorScore &score) {
                    if (const auto *flow = std::get_if<AnomalyNodeFlow>(&score.detail)) {
                      somWinner = score.output.winner;
                      winnerVersion = flow->modelVersion;
                    }
                    emit detectorScore(score);
                  },
                  [this](const auto &alert) { emit detectorAlert(alert); }}),
      detectionSettings(detectors) {
  tcpTimer.setInterval(5);
  flowTimer.setInterval(100);
  connect(&tcpTimer, &QTimer::timeout, this, &RuntimeApplication::pollTcp);
  connect(&flowTimer, &QTimer::timeout, this, &RuntimeApplication::pollFlow);
  connect(
      &receiver, &PacksReceiver::captureFailed, this,
      [this](const QString &message) {
        if (!stopped)
          emit captureFailed(message);
      },
      Qt::QueuedConnection);
  connect(
      &receiver, &PacksReceiver::captureRecovered, this,
      [this] {
        if (!stopped)
          emit captureRecovered();
      },
      Qt::QueuedConnection);
}

RuntimeApplication::~RuntimeApplication() { stop(); }

detection::SomMap RuntimeApplication::somMap() const {
  auto map = detectors.somMap();
  if (map.version == winnerVersion)
    map.winner = somWinner;
  return map;
}

std::optional<detection::SomCellDetails> RuntimeApplication::somCell(int row, int column) const {
  return detectors.somCell(row, column);
}
QString RuntimeApplication::flowModelError() const { return receiver.flowModelError(); }
QString RuntimeApplication::tcpModelError() const { return receiver.tcpModelError(); }
QString RuntimeApplication::captureError() const { return receiver.captureError(); }
quint64 RuntimeApplication::droppedAnomalyCount() const { return receiver.droppedAnomalyCount(); }
quint64 RuntimeApplication::droppedCaptureCount() const { return receiver.droppedCaptureCount(); }
std::vector<AlertHistory::Alert> RuntimeApplication::alertHistory(DetectorId detector) const {
  return processing.history().forDetector(detector);
}

void RuntimeApplication::startCapture() {
  if (!stopped)
    receiver.start();
}

void RuntimeApplication::startMonitoring() {
  if (monitoring || stopped)
    return;
  monitoring = true;
  tcpTimer.start();
  flowTimer.start();
  policyMonitoring.start();
}

void RuntimeApplication::stop() {
  if (std::exchange(stopped, true))
    return;
  tcpTimer.stop();
  flowTimer.stop();
  policyMonitoring.stopScheduling();
  detectionSettings.wait();
  receiver.stop();
  automaticRules.stop();
  policyMonitoring.wait();
  automaticRules.clearKernelRules();
}

void RuntimeApplication::pollTcp() {
  if (stopped)
    return;
  const auto &settings = detectionSettings.values();
  processing.processTcp(
      settings.pstPolicy(), settings.tcpDropPorts, [this](double score) { emit tcpScore(score); },
      [this](const auto &update) { emit tcpAlert(update); });
  processing.processDetectorScores();
}

void RuntimeApplication::pollFlow() {
  if (stopped)
    return;
  const auto &settings = detectionSettings.values();
  processing.processFlow(
      settings.somPolicy(), [this](double score, int winner) { emit flowScore(score, winner); },
      [this](const auto &update) { emit flowAlert(update); });
  processing.processDetectorScores();
}

void RuntimeApplication::correct(AlertId id, std::function<void(const AlertCorrectionResult &)> finished,
                                 const std::function<void()> &flowModelReloaded) {
  if (stopped) {
    finished({AlertCorrectionStatus::Unavailable, {}});
    return;
  }
  QTimer *timer = nullptr;
  if (const auto *alert = processing.history().find(id)) {
    if (std::holds_alternative<AnomalyNodeFlow>(alert->result.detail))
      timer = &flowTimer;
    else if (std::holds_alternative<AnomalyNodeTCP>(alert->result.detail))
      timer = &tcpTimer;
  }
  const bool wasActive = timer && timer->isActive();
  if (timer)
    timer->stop();
  reactions.correct(
      processing, id,
      [this, timer, wasActive, finished = std::move(finished)](const auto &result) {
        if (stopped)
          return;
        if (wasActive)
          timer->start();
        finished(result);
      },
      flowModelReloaded);
}

} // namespace

std::unique_ptr<AdsApplication> createAdsApplication(DetectorScorers scorers) {
  return composeAdsApplication(std::make_unique<PacksReceiver>(std::move(scorers)),
                               std::make_unique<NetLinkManager>());
}

std::unique_ptr<AdsApplication> composeAdsApplication(std::unique_ptr<PacksReceiver> capture,
                                                      std::unique_ptr<NetLinkManager> kernel) {
  return std::make_unique<RuntimeApplication>(std::move(capture), std::move(kernel));
}

std::unique_ptr<AdsApplication> bindAdsApplication(PacksReceiver &capture, NetLinkManager *kernel) {
  return std::make_unique<RuntimeApplication>(capture, kernel);
}

bool validatePolicyFile(const QString &path, bool refreshNames) {
  return PolicyOperations(sqlitePolicyStore()).validateDatabase(path, refreshNames);
}

PolicyOperations::BootStatus loadPolicyAtStartup(const QString &path) {
  return PolicyOperations(sqlitePolicyStore()).loadAtStartup(path, [](const auto &saved) {
    NetLinkManager kernel;
    return kernel.publishSavedPolicy(saved);
  });
}
