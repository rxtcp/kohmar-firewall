#include "device_reporter.h"

#include "../../Runtime/application.h"

#include <QDateTime>
#include <QtEndian>

namespace device {
namespace {
QString alertId(AlertId id) { return QString::number(static_cast<quint64>(id)); }
QJsonObject features(const DetectorScore &result) {
  if (const auto *tcp = std::get_if<TcpObservation>(&result.detail)) {
    return {{"states", QString::fromLatin1(tcp->states.right(64))},
            {"state_count", tcp->states.size()},
            {"source_port", tcp->source.port},
            {"destination_port", tcp->destination.port},
            {"predictor", int(tcp->predictor)}};
  }
  if (const auto *flow = std::get_if<FlowObservation>(&result.detail)) {
    QJsonObject data{{"winner", flow->winner},
                     {"model_version", QString::number(quint64(flow->modelVersion))},
                     {"packets", flow->packetCount},
                     {"size_average", flow->flow_size_average},
                     {"new_tcp", flow->flow_new_tcp_conn_count},
                     {"udp", flow->flow_udp_count},
                     {"icmp", flow->flow_icmp_count},
                     {"sources", flow->flow_diff_ip_src_count},
                     {"low_activity", flow->flow_low_active_conn_count},
                     {"small", flow->flow_little_count},
                     {"large", flow->flow_big_count}};
    if (flow->dimension == 9)
      data.insert("packets_per_second", flow->packetsPerSecond);
    return data;
  }
  return {};
}
QJsonValue targetView(const DetectorScore &result) {
  const auto &target = result.output.target;
  if (!target)
    return {};
  const auto direction = target->direction == detection::ReactionDirection::Input ? policy::Direction::Input
                                                                                  : policy::Direction::Output;
  const auto protocol = [](detection::ReactionProtocol value) {
    using P = detection::ReactionProtocol;
    switch (value) {
    case P::Tcp:
      return policy::Protocol::Tcp;
    case P::Udp:
      return policy::Protocol::Udp;
    case P::Icmp:
      return policy::Protocol::Icmp;
    case P::Any:
      return policy::Protocol::Any;
    }
    return policy::Protocol::Any;
  };
  return matchView({direction, qFromBigEndian(target->source), qFromBigEndian(target->destination),
                    target->sourcePort, target->destinationPort, protocol(target->protocol),
                    policy::Verdict::Drop});
}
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
    ++alertCount;
    events.append("alert", {{"alert_id", alertId(event.alert.id)},
                            {"detector", result.detector == DetectorId::Pst ? "pst" : "som"},
                            {"score", result.output.score},
                            {"threshold", *result.policy.threshold},
                            {"features", features(result)},
                            {"target", targetView(result)},
                            {"can_correct", event.alert.canCorrect()}});
  });
  connect(&application, &AdsApplication::automaticRuleLinked, this,
          [this](AlertId alert, policy::RuleId rule) {
            events.append("rule_linked", {{"alert_id", alertId(alert)}, {"rule_id", rule.value}});
          });
  const auto report = [this](policy::RuleId rule, QString status) {
    if (status == "applied" && !firstSeen.contains(rule.value))
      firstSeen.insert(rule.value, scoresClock.elapsed());
    if (status == "rejected" || status == "cleared")
      firstSeen.remove(rule.value);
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
  for (const auto &rule : application.automaticPolicy().installedRules()) {
    auto entry = matchView(rule.match);
    entry.insert("rule_id", rule.id.value);
    entry.insert("packets_matched", QString::number(rule.packetsMatched));
    if (firstSeen.contains(rule.id.value))
      entry.insert(
          "estimated_seconds_left",
          std::max<qint64>(0, 600 - (scoresClock.elapsed() - firstSeen.value(rule.id.value)) / 1000));
    automatic.append(entry);
  }
  return {{"metrics", metrics.sample()},
          {"alerts_total", QString::number(alertCount)},
          {"capture_active", capture.captureActive},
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
