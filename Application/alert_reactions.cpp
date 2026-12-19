#include "alert_reactions.h"

#include <QPointer>
#include <QtEndian>
#include <utility>

namespace {
AlertCorrectionStatus correctionStatus(AnomalyProcessing::CorrectionStatus status) {
  using Detection = AnomalyProcessing::CorrectionStatus;
  switch (status) {
  case Detection::Prepared:
    return AlertCorrectionStatus::Corrected;
  case Detection::PreviousFlowModel:
    return AlertCorrectionStatus::PreviousFlowModel;
  case Detection::SaveFailed:
    return AlertCorrectionStatus::SaveFailed;
  case Detection::Unavailable:
    return AlertCorrectionStatus::Unavailable;
  case Detection::Busy:
    return AlertCorrectionStatus::Busy;
  }
  return AlertCorrectionStatus::Unavailable;
}
policy::Protocol ruleProtocol(detection::ReactionProtocol protocol) {
  switch (protocol) {
  case detection::ReactionProtocol::Tcp:
    return policy::Protocol::Tcp;
  case detection::ReactionProtocol::Udp:
    return policy::Protocol::Udp;
  case detection::ReactionProtocol::Icmp:
    return policy::Protocol::Icmp;
  case detection::ReactionProtocol::Any:
    break;
  }
  return policy::Protocol::Any;
}
} // namespace

void AlertReactions::request(AlertId alert, const detection::ReactionTarget &target,
                             detection::ReactionSource source) {
  if (!enabled)
    return;
  const policy::RuleMatch match{target.direction == detection::ReactionDirection::Input
                                    ? policy::Direction::Input
                                    : policy::Direction::Output,
                                qFromBigEndian(target.source),
                                qFromBigEndian(target.destination),
                                target.sourcePort,
                                target.destinationPort,
                                ruleProtocol(target.protocol),
                                policy::Verdict::Drop};
  const auto origin =
      source == detection::ReactionSource::Tcp ? AutomaticRules::Origin::Tcp : AutomaticRules::Origin::Flow;
  if (const auto rule = automaticRules.enqueue(match, origin)) {
    byAlert.insert_or_assign(alert, *rule);
    if (linked)
      linked(alert, rule->id);
  }
}

void AlertReactions::forget(AlertId alert) { byAlert.erase(alert); }

void AlertReactions::withdraw(AlertId alert, std::function<void(bool)> finished) {
  const auto rule = byAlert.find(alert);
  if (rule == byAlert.end()) {
    finished(true);
    return;
  }
  automaticRules.revoke(rule->second, std::move(finished));
}

void AlertReactions::correct(AnomalyProcessing &processing, AlertId alert,
                             std::function<void(const AlertCorrectionResult &)> finished,
                             const std::function<void()> &flowModelReloaded) {
  processing.prepareCorrection(
      alert,
      [this, detection = QPointer<AnomalyProcessing>(&processing), alert,
       finished = std::move(finished)](AnomalyProcessing::CorrectionResult prepared) mutable {
        using Status = AnomalyProcessing::CorrectionStatus;
        AlertCorrectionResult result{correctionStatus(prepared.status), std::move(prepared.error),
                                     prepared.feedbackSaved, std::move(prepared.flowModel)};
        if (prepared.status != Status::Prepared && prepared.status != Status::PreviousFlowModel) {
          finished(result);
          return;
        }
        if (const auto rule = byAlert.find(alert); rule != byAlert.end())
          result.withdrawnRuleId = rule->second.id.value;
        withdraw(alert, [this, detection, alert, result = std::move(result),
                         finished = std::move(finished)](bool removed) mutable {
          if (!detection)
            return;
          detection->finishCorrection(removed);
          if (removed)
            forget(alert);
          else
            result.status = AlertCorrectionStatus::RuleRemovalPending;
          finished(result);
        });
      },
      flowModelReloaded);
}
