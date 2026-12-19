#include "compose.h"
#include "compose_adapters.h"
#include "policy_monitoring.h"

#include "../Application/alert_reactions.h"
#include "data/ads_paths.h"
#include "adapters/capture_detection.h"

#include "../Policy/adapters/netlink/netlinkmanager.h"
#include "../Capture/packet_receiver.h"
#include "../Policy/adapters/netlink/netlink_policy_kernel.h"
#include "../Policy/adapters/sqlite/sqlite_policy_store.h"
#include "../Policy/adapters/dns/policy_name_resolver.h"

#include <QTimer>
#include <utility>

namespace {
class RuntimeApplication final : public AdsApplication {
public:
  RuntimeApplication(std::unique_ptr<PacketReceiver> capture, std::unique_ptr<NetLinkManager> kernel,
                     QString database);
  RuntimeApplication(PacketReceiver &capture, NetLinkManager *kernel, QString database);
  ~RuntimeApplication() override;

  void startCapture() override;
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
  detection::CaptureStatistics captureStatistics() const override { return receiver.captureStatistics(); }
  std::vector<AlertHistory::Alert> alertHistory(DetectorId detector) const override;

  InitialPolicy initializePolicy() override { return policyMonitoring.initialize(); }
  bool submitPolicyChange(policy::PolicyChange change, QObject &client, PolicyCompletion complete) override {
    return policyMonitoring.submit(std::move(change), client, std::move(complete));
  }
  PolicyOperations &policyOperations() override { return policy; }
  AutomaticPolicy &automaticPolicy() override { return automaticRules; }
  bool policyRefreshActive() const override { return policyMonitoring.refreshActive(); }
  PolicySynchronization policySynchronization() const override { return policyMonitoring.synchronization(); }
  void synchronizePolicy(bool refreshNames) override { policyMonitoring.synchronizePolicy(refreshNames); }
  void refreshFirewallStatus() override { policyMonitoring.refreshFirewallStatus(); }
  bool setFiltering(bool enabled) override { return policyMonitoring.setFiltering(enabled); }

private:
  RuntimeApplication(PacketReceiver &capture, std::shared_ptr<const PolicyKernel> kernel, QString database);

  std::unique_ptr<PacketReceiver> captureOwner;
  std::unique_ptr<NetLinkManager> kernelOwner;
  PacketReceiver &receiver;
  CaptureDetection detectors;
  const QString policyDatabase;
  std::unique_ptr<const PolicyStore> policyStore = sqlitePolicyStoreFor(policyDatabase);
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

RuntimeApplication::RuntimeApplication(std::unique_ptr<PacketReceiver> capture,
                                       std::unique_ptr<NetLinkManager> kernel, QString database)
    : RuntimeApplication(*capture, kernel.get(), std::move(database)) {
  captureOwner = std::move(capture);
  kernelOwner = std::move(kernel);
}

RuntimeApplication::RuntimeApplication(PacketReceiver &capture, NetLinkManager *kernel, QString database)
    : RuntimeApplication(capture, bindPolicyKernel(kernel), std::move(database)) {}

RuntimeApplication::RuntimeApplication(PacketReceiver &capture, std::shared_ptr<const PolicyKernel> kernel,
                                       QString database)
    : receiver(capture), detectors(capture), policyDatabase(std::move(database)),
      policy(*policyStore, kernel, &systemNameResolver(),
             [this](const auto &mutation) { return policyMonitoring.mutate(mutation); }),
      automaticRules(std::move(kernel)), policyMonitoring(*this, policy, automaticRules, policyDatabase),
      reactions(automaticRules,
                [this](AlertId alert, policy::RuleId rule) { emit automaticRuleLinked(alert, rule); }),
      processing(detectors, &reactions,
                 {[this](const DetectorScore &score) {
                    if (const auto *flow = std::get_if<FlowObservation>(&score.detail)) {
                      somWinner = score.output.winner;
                      winnerVersion = flow->modelVersion;
                    }
                    emit detectorScore(score);
                  },
                  [this](const auto &alert) { emit detectorAlert(alert); }}),
      detectionSettings(detectors) {
  connect(this, &AdsApplication::firewallUpdated, this, [this](const auto &view, bool) {
    if (view && view->state)
      reactions.setEnabled(view->state->configured && view->state->enabled && view->state->hooksActive);
  });
  tcpTimer.setInterval(5);
  flowTimer.setInterval(100);
  connect(&tcpTimer, &QTimer::timeout, this, &RuntimeApplication::pollTcp);
  connect(&flowTimer, &QTimer::timeout, this, &RuntimeApplication::pollFlow);
  connect(
      &receiver, &PacketReceiver::captureFailed, this,
      [this](const QString &message) {
        if (!stopped)
          emit captureFailed(message);
      },
      Qt::QueuedConnection);
  connect(
      &receiver, &PacketReceiver::captureRecovered, this,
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
  const auto startPolling = [this] {
    if (!stopped) {
      tcpTimer.start();
      flowTimer.start();
    }
  };
  if (policy.hasKernel()) {
    // Capture already runs. Check whether reactions are allowed before consuming its first alert.
    reactions.setEnabled(false);
    connect(this, &AdsApplication::firewallUpdated, this, startPolling, Qt::SingleShotConnection);
    policyMonitoring.refreshFirewallStatus();
  } else {
    startPolling();
  }
  policyMonitoring.start();
}

void RuntimeApplication::stop() {
  if (std::exchange(stopped, true))
    return;
  tcpTimer.stop();
  flowTimer.stop();
  policyMonitoring.stopScheduling();
  detectionSettings.stop();
  processing.stop();
  receiver.stop();
  automaticRules.stop();
  policyMonitoring.wait();
  automaticRules.clearKernelRules();
}

void RuntimeApplication::pollTcp() {
  if (stopped)
    return;
  const auto &settings = detectionSettings.values();
  processing.processTcp(settings.pstPolicy(), settings.tcpDropPorts);
  processing.processDetectorScores();
}

void RuntimeApplication::pollFlow() {
  if (stopped)
    return;
  const auto &settings = detectionSettings.values();
  processing.processFlow(settings.somPolicy());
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
    if (std::holds_alternative<FlowObservation>(alert->result.detail))
      timer = &flowTimer;
    else if (std::holds_alternative<TcpObservation>(alert->result.detail))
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
  const AdsPaths paths;
  return std::make_unique<RuntimeApplication>(std::make_unique<PacketReceiver>(std::move(scorers), paths),
                                              std::make_unique<NetLinkManager>(), paths.database());
}

AdsApplicationFactory prepareAdsApplication(QThread &applicationThread, const AdsPaths &paths,
                                            QString policyDatabase) {
  auto capture = std::make_shared<std::unique_ptr<PacketReceiver>>(
      std::make_unique<PacketReceiver>(DetectorScorers{}, paths));
  (*capture)->moveToThread(&applicationThread);
  return [capture = std::move(capture),
          database = std::move(policyDatabase)]() mutable -> std::unique_ptr<AdsApplication> {
    if (!*capture)
      return {};
    return std::make_unique<RuntimeApplication>(std::move(*capture), std::make_unique<NetLinkManager>(),
                                                std::move(database));
  };
}

std::unique_ptr<AdsApplication> composeAdsApplication(std::unique_ptr<PacketReceiver> capture,
                                                      std::unique_ptr<NetLinkManager> kernel) {
  return std::make_unique<RuntimeApplication>(std::move(capture), std::move(kernel), AdsPaths{}.database());
}

std::unique_ptr<AdsApplication> bindAdsApplication(PacketReceiver &capture, NetLinkManager *kernel) {
  return std::make_unique<RuntimeApplication>(capture, kernel, AdsPaths{}.database());
}

bool validatePolicyFile(const QString &path, bool refreshNames) {
  return PolicyOperations(sqlitePolicyStore(), {}, &systemNameResolver())
      .validateDatabase(path, refreshNames);
}

bool initializePolicyFile(const QString &path) { return sqlitePolicyStore().initialize(path); }

PolicyOperations::BootResult loadPolicyAtStartup(const QString &path) {
  return PolicyOperations(sqlitePolicyStore(), {}, &systemNameResolver())
      .loadAtStartup(path, [](const auto &saved) {
        NetLinkManager kernel;
        return kernel.publishSavedPolicyWithStatus(saved);
      });
}
