#ifndef DETECTION_ALERT_HISTORY_H
#define DETECTION_ALERT_HISTORY_H

#include "detection_input.h"

#include <QTime>
#include <deque>
#include <map>
#include <optional>
#include <variant>

enum class AlertId : quint64 { Invalid = 0 };
Q_DECLARE_METATYPE(AlertId)

class AlertHistory {
public:
  static constexpr int limit = 512;
  enum class CorrectionPhase { Open, Saved };
  enum class CorrectionStart { Started, Busy, Unavailable };
  enum class CorrectionRecorded { AlreadySaved, PreviousFlowModel };
  struct DetectorFeedback {
    DetectorId detector;
    QByteArray data;
  };
  using CorrectionWork = std::variant<TcpCorrection, AnomalyNodeFlow, DetectorFeedback, CorrectionRecorded>;

  struct Alert {
    AlertId id;
    DetectorScore result;
    QTime time;
    CorrectionPhase correction = CorrectionPhase::Open;
    bool canCorrect() const;
  };

  struct AddedAlert {
    AlertId id;
    std::optional<AlertId> evicted;
  };

  std::optional<AddedAlert> observe(const DetectorScore &result, QTime observedAt);
  const Alert *find(AlertId id) const;
  std::vector<Alert> forDetector(DetectorId detector) const;
  bool correctionPending() const { return correcting != AlertId::Invalid; }
  bool tcpCorrectionPending() const;
  bool flowCorrectionPending() const;
  bool extensionCorrectionPending() const;
  CorrectionStart startCorrection(AlertId id);
  std::optional<CorrectionWork> correctionWork(FlowModelVersion currentFlowModel) const;
  void markCorrectionSaved();
  void finishCorrection(bool corrected);

private:
  quint64 nextId = 1;
  AlertId correcting = AlertId::Invalid;
  std::map<AlertId, Alert> entries;
  std::map<DetectorId, std::deque<AlertId>> byDetector;
};

#endif
