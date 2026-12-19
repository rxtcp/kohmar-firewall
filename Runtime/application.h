#ifndef RUNTIME_APPLICATION_H
#define RUNTIME_APPLICATION_H

#include "../Application/alert_correction.h"
#include "../Detection/application/anomaly_processing.h"
#include "../Detection/application/detection_settings.h"
#include "../Detection/application/detector_training.h"
#include "../Detection/domain/capture_statistics.h"
#include "../Detection/domain/som_view.h"
#include "../Policy/application/policy_operations.h"

#include "../Policy/application/automatic_policy.h"

#include <chrono>
#include <memory>

class AdsApplication : public QObject {
  Q_OBJECT
public:
  struct InitialPolicy {
    PolicyOperations::SavedPolicy saved;
    std::optional<PolicyOperations::FirewallView> firewall;
    bool automaticLoaded = false;
  };

  struct PolicySynchronization {
    using Clock = std::chrono::steady_clock;
    std::optional<policy::SavedPolicy> desired;
    std::optional<policy::SavedPolicy> lastConfirmed;
    std::optional<Clock::time_point> confirmedAt;
    std::optional<Clock::time_point> nextAttempt;
    std::optional<std::chrono::milliseconds> lastOperationDuration;
    std::optional<policy::PublicationIssue> issue;

    std::optional<std::chrono::milliseconds> confirmationAge() const {
      if (!confirmedAt)
        return std::nullopt;
      return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - *confirmedAt);
    }
  };

  ~AdsApplication() override = default;

  virtual void startCapture() = 0;
  virtual void startMonitoring() = 0;
  virtual void stop() = 0;

  virtual void pollTcp() = 0;
  virtual void pollFlow() = 0;
  virtual bool correctionPending() const = 0;
  virtual void correct(AlertId id, std::function<void(const AlertCorrectionResult &)> finished,
                       const std::function<void()> &flowModelReloaded = {}) = 0;

  virtual DetectionSettings &settings() = 0;
  virtual TcpTraining tcpTraining() = 0;
  virtual FlowTraining flowTraining() = 0;
  virtual detection::SomMap somMap() const = 0;
  virtual std::optional<detection::SomCellDetails> somCell(int row, int column) const = 0;
  virtual QString flowModelError() const = 0;
  virtual QString tcpModelError() const = 0;
  virtual QString captureError() const = 0;
  virtual quint64 droppedAnomalyCount() const = 0;
  virtual quint64 droppedCaptureCount() const = 0;
  virtual detection::CaptureStatistics captureStatistics() const = 0;
  virtual std::vector<AlertHistory::Alert> alertHistory(DetectorId detector) const = 0;

  virtual InitialPolicy initializePolicy() = 0;
  using PolicyCompletion = std::function<void(const std::optional<PolicyOperations::ChangeResult> &)>;
  virtual bool submitPolicyChange(policy::PolicyChange change, QObject &client,
                                  PolicyCompletion complete) = 0;
  virtual PolicyOperations &policyOperations() = 0;
  virtual AutomaticPolicy &automaticPolicy() = 0;
  virtual bool policyRefreshActive() const = 0;
  virtual PolicySynchronization policySynchronization() const = 0;
  virtual void synchronizePolicy(bool refreshNames) = 0;
  virtual void refreshFirewallStatus() = 0;
  virtual bool setFiltering(bool enabled) = 0;

signals:
  void detectorScore(const DetectorScore &score);
  void detectorAlert(const AnomalyProcessing::DetectorAlert &alert);
  void automaticRuleLinked(AlertId alert, policy::RuleId rule);
  void captureFailed(const QString &message);
  void captureRecovered();
  void policyRefreshActivity(bool active);
  void savedPolicyUpdated(const std::optional<PolicyOperations::SavedPolicy> &result);
  void savedPolicyRefreshed();
  void firewallUpdated(const std::optional<PolicyOperations::FirewallView> &result, bool changed);
};

#endif
