#include "device_reporter.h"

#include "../../Runtime/application.h"

#include <QDateTime>

namespace device {
namespace {
QString alertId(AlertId id) { return QString::number(static_cast<quint64>(id)); }
} // namespace

Reporter::Reporter(AdsApplication &application) : application(application) {
  scoresClock.start();
  connect(&application, &AdsApplication::detectorScore, this, [this](const auto &score) {
    if ((score.detector != DetectorId::Pst && score.detector != DetectorId::Som) ||
        !detection::scoreHasThreshold(score))
      return;
    const bool pst = score.detector == DetectorId::Pst;
    auto &nextSample = pst ? nextPstSample : nextSomSample;
    const auto elapsed = scoresClock.elapsed();
    if (elapsed < nextSample)
      return;
    nextSample = elapsed + 250;
    scoreSamples.append(
        QJsonObject{{"detector", pst ? "pst" : "som"},
                    {"timestamp_ns", QString::number(QDateTime::currentMSecsSinceEpoch()) + "000000"},
                    {"score", score.output.score},
                    {"threshold", *score.policy.threshold},
                    {"alert", detection::scoreTriggersAlert(score)}});
    if (scoreSamples.size() > 128)
      scoreSamples.removeFirst();
  });
  connect(&application, &AdsApplication::detectorAlert, this, [this](const auto &event) {
    const auto &result = event.alert.result;
    if (result.detector != DetectorId::Pst && result.detector != DetectorId::Som)
      return;
    if (!detection::scoreHasThreshold(result))
      return;
    events.append("alert", {{"alert_id", alertId(event.alert.id)},
                            {"detector", result.detector == DetectorId::Pst ? "pst" : "som"},
                            {"score", result.output.score},
                            {"threshold", *result.policy.threshold},
                            {"can_correct", event.alert.canCorrect()}});
  });
  connect(&application, &AdsApplication::automaticRuleLinked, this,
          [this](AlertId alert, policy::RuleId rule) {
            events.append("rule_linked", {{"alert_id", alertId(alert)}, {"rule_id", rule.value}});
          });
  const auto report = [this](policy::RuleId rule, QString status) {
    events.append("rule_status", {{"rule_id", rule.value}, {"status", status}});
  };
  auto &automatic = application.automaticPolicy();
  connect(
      &automatic, &AutomaticPolicy::ruleStatusChanged, this,
      [report](const auto &rule, auto, bool pending) { report(rule.id, pending ? "pending" : "applied"); });
  connect(&automatic, &AutomaticPolicy::ruleStatusCleared, this,
          [report](auto id) { report(id, "cleared"); });
  connect(&automatic, &AutomaticPolicy::ruleRejected, this, [report](auto id) { report(id, "rejected"); });
  connect(&application, &AdsApplication::firewallUpdated, this, [this](const auto &view, bool) {
    filter = QJsonValue();
    if (view && view->state) {
      const auto &state = *view->state;
      filter = QJsonObject{{"configured", state.configured},
                           {"enabled", state.enabled},
                           {"policy_ready", state.policyReady},
                           {"hooks_active", state.hooksActive}};
    }
  });
}

QJsonObject Reporter::snapshot() const {
  const auto capture = application.captureStatistics();
  QJsonArray automatic;
  for (const auto &rule : application.automaticPolicy().installedRules())
    automatic.append(
        QJsonObject{{"rule_id", rule.id.value}, {"packets_matched", QString::number(rule.packetsMatched)}});
  return {{"capture_active", capture.captureActive},
          {"capture_error", application.captureError().left(256)},
          {"pst_error", application.tcpModelError().left(256)},
          {"som_error", application.flowModelError().left(256)},
          {"captured_packets", QString::number(capture.capturedPackets)},
          {"processed_packets", QString::number(capture.processedPackets)},
          {"kernel_losses", QString::number(capture.kernelCaptureLosses)},
          {"ring_losses", QString::number(capture.ringSlotsSkipped)},
          {"capture_queue_losses", QString::number(capture.captureQueueLosses)},
          {"score_queue_losses", QString::number(capture.scoreQueueLosses)},
          {"dropped_events", events.droppedCount()},
          {"filter", filter},
          {"automatic_rules", automatic},
          {"score_samples", scoreSamples}};
}
} // namespace device
