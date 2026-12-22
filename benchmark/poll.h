#pragma once

#include <QByteArray>
#include <QString>
#include <atomic>
#include <thread>

#ifdef KOHMAR_KAFKA
#include "kafka.h"
#endif

namespace benchmark {
class Poll {
public:
  explicit Poll(QString attempt, bool local);
  QByteArray apply(const QByteArray &command, const QByteArray &parameter);

private:
  enum class Progress { Idle, Running, Complete, Failed };
  QString attempt;
  QByteArray fault{"internal"};
  quint16 port{};
  bool local;
  bool linked{};
  std::atomic<Progress> progress{Progress::Idle};
  std::atomic<quint64> counts{};
  std::atomic<int> queueDepth{};
  std::atomic<qint64> clockOrigin{};
#ifdef KOHMAR_KAFKA
  std::unique_ptr<Kafka> kafka;
#endif
  std::jthread worker;
};
} // namespace benchmark
