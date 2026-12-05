#ifndef RUNTIME_APPLICATION_H
#define RUNTIME_APPLICATION_H

#include "../Application/alert_correction.h"
#include "../Detection/application/anomaly_processing.h"
#include "../Detection/application/detector_training.h"
#include "../Detection/domain/som_view.h"
#include "../Policy/application/policy_operations.h"

#include "../Policy/application/automatic_rules.h"

#include <memory>

class AdsApplication : public QObject {
  Q_OBJECT
public:
  struct InitialPolicy {
    PolicyOperations::SavedPolicy saved;
    std::optional<PolicyOperations::FirewallView> firewall;
    bool automaticLoaded = false;
  };

  ~AdsApplication() override = default;

  virtual void startCapture() = 0;
  virtual void setPolicyRefreshGuard(std::function<bool()> canRefresh) = 0;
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
  virtual std::vector<AlertHistory::Alert> alertHistory(DetectorId detector) const = 0;

  virtual InitialPolicy initializePolicy() = 0;
  virtual PolicyOperations &policyOperations() = 0;
  virtual AutomaticRules &automaticPolicy() = 0;
  virtual bool policyRefreshActive() const = 0;
  virtual void markPolicyPending() = 0;
  virtual void synchronizePolicy(bool refreshNames) = 0;
  virtual void refreshFirewallStatus() = 0;
  virtual bool setFiltering(bool enabled) = 0;

signals:
  void tcpScore(double score);
  void flowScore(double score, int winner);
  void tcpAlert(const AnomalyProcessing::TcpAlertUpdate &update);
  void flowAlert(const AnomalyProcessing::AlertUpdate &update);
  void detectorScore(const DetectorScore &score);
  void detectorAlert(const AnomalyProcessing::DetectorAlert &alert);
  void captureFailed(const QString &message);
  void captureRecovered();
  void policyRefreshActivity(bool active);
  void savedPolicyUpdated(const std::optional<PolicyOperations::SavedPolicy> &result);
  void savedPolicyRefreshed();
  void firewallUpdated(const std::optional<PolicyOperations::FirewallView> &result, bool changed);
};

#endif
