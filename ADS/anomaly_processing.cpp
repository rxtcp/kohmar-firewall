#include "anomaly_processing.h"

#include "../Common/ads_paths.h"
#include "../Common/packsreceiver.h"
#include "automatic_rules.h"
#include "background_task.h"
#include "detector_training.h"

#include <QHostAddress>
#include <QPointer>

namespace {
constexpr int batchLimit = 64;
}

void AnomalyProcessing::processTcp(const Settings &settings, const int &dropPorts,
                                   const std::function<void(double)> &score,
                                   const std::function<void(const TcpAlertUpdate &)> &alert) {
  if (alerts.tcp(correcting))
    return;
  AnomalyNodeTCP result{};
  for (int count = 0; count < batchLimit && receiver.getTcpAnomalyFromQueue(&result); ++count) {
    if (score)
      score(result.anomaly);
    settings.guard.wait();
    const int threshold = settings.threshold;
    const bool generate = settings.generateRules;
    const int ports = dropPorts;
    settings.guard.post();
    if (result.anomaly < threshold)
      continue;

    const auto added = alerts.add(result);
    if (rules && added.evicted)
      rules->forgetAlert(*added.evicted);
    const auto source = QHostAddress(ntohl(result.src_ip)).toString();
    const auto destination = QHostAddress(ntohl(result.dest_ip)).toString();
    if (alert)
      alert({{added, alerts.tcp(added.id)->time, result.anomaly},
             source,
             result.src_port,
             destination,
             result.dest_port});
    if (rules && generate && result.direction) {
      rules->enqueue({0, result.direction, source, destination,
                      ports == TCP_DROP_SRC_PORT_ONLY ? result.src_port : -1,
                      ports == TCP_DROP_DEST_PORT_ONLY ? result.dest_port : -1, 1, _DROP, "-", "-"},
                     added.id, AutomaticRules::Origin::Tcp);
    }
  }
}

void AnomalyProcessing::processFlow(const Settings &settings, const std::function<void(double, int)> &score,
                                    const std::function<void(const AlertUpdate &)> &alert) {
  if (alerts.flow(correcting))
    return;
  AnomalyNodeFlow result{};
  for (int count = 0; count < batchLimit && receiver.getFlowAnomalyFromQueue(&result); ++count) {
    if (score)
      score(result.anomaly, result.winner);
    settings.guard.wait();
    const int threshold = settings.threshold;
    const bool generate = settings.generateRules;
    settings.guard.post();
    if (result.anomaly < threshold)
      continue;

    const auto added = alerts.add(result);
    if (rules && added.evicted)
      rules->forgetAlert(*added.evicted);
    if (alert)
      alert({added, alerts.flow(added.id)->time, result.anomaly});
    if (rules && generate && result.target.direction) {
      const auto source = QHostAddress(ntohl(result.target.source)).toString();
      const auto destination = QHostAddress(ntohl(result.target.destination)).toString();
      rules->enqueue(
          {0, result.target.direction, source, destination, -1, -1, result.target.protocol, _DROP, "-", "-"},
          added.id, AutomaticRules::Origin::Flow);
    }
  }
}

void AnomalyProcessing::removeAlert(AlertId id) {
  if (rules)
    rules->forgetAlert(id);
  alerts.remove(id);
}

void AnomalyProcessing::correct(AlertId id, std::function<void(const CorrectionResult &)> finished,
                                const std::function<void()> &flowModelReloaded) {
  if (correctionPending()) {
    finished({CorrectionStatus::Busy, {}});
    return;
  }
  const auto *tcp = alerts.tcp(id);
  const auto *flow = alerts.flow(id);
  if (!tcp && !flow) {
    finished({CorrectionStatus::Unavailable, {}});
    return;
  }

  correcting = id;
  bool previousFlowModel = false;
  if (tcp && !tcp->correctionSaved) {
    const bool saved = runResponsive([this, result = tcp->result] {
      return receiver.retrainPredictor(result.states, result.predictor, result.context);
    });
    if (!saved) {
      correcting = AlertId::Invalid;
      finished({CorrectionStatus::SaveFailed, {}});
      return;
    }
    alerts.markCorrectionSaved(id);
  } else if (flow && !flow->correctionSaved) {
    const auto version = flow->result.modelVersion;
    previousFlowModel = version && version != receiver.currentFlowModelVersion();
    if (!previousFlowModel) {
      const auto path = AdsPaths::file("flow.samples");
      const int referenceWindow = receiver.sampleReferenceWindow();
      auto error = runResponsive([path, referenceWindow, sample = makeFlowSample(flow->result)] {
        QString error;
        if (SampleSom::save(path, {sample.get()}, referenceWindow, true, true, error))
          return std::optional<QString>{};
        return std::optional<QString>{error};
      });
      if (error) {
        correcting = AlertId::Invalid;
        finished({CorrectionStatus::SaveFailed, *error});
        return;
      }
      alerts.markCorrectionSaved(id);
      reloadFlowModel(receiver);
      if (flowModelReloaded)
        flowModelReloaded();
    }
  }

  const auto withdrawn = [self = QPointer<AnomalyProcessing>(this), id, previousFlowModel,
                          finished = std::move(finished)](bool removed) {
    if (!self)
      return;
    self->correcting = AlertId::Invalid;
    if (!removed) {
      finished({CorrectionStatus::RuleRemovalPending, {}});
      return;
    }
    self->removeAlert(id);
    finished({previousFlowModel ? CorrectionStatus::PreviousFlowModel : CorrectionStatus::Corrected, {}});
  };
  if (rules)
    rules->revokeAsync(id, withdrawn);
  else
    withdrawn(true);
}
