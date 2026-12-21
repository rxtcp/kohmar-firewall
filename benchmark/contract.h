#pragma once

#include <QJsonObject>
#include <expected>

namespace benchmark {
QByteArray canonical(const QJsonValue &value);
QString digest(const QJsonValue &value);

class Contract {
public:
  explicit Contract(const QByteArray &definitions);
  std::expected<QJsonObject, QString> read(const QString &kind, const QByteArray &document) const;
  std::expected<QJsonObject, QString> resolve(const QJsonObject &request, const QJsonObject &profile) const;

private:
  QString check(QJsonValue rule, const QJsonValue &value, const QString &path) const;
  QJsonObject definitions;
};

quint64 word(quint64 seed, int repeat, quint64 index);
qint64 scheduledNs(qint64 index, qint64 count, int rate, const QString &scenario, quint64 seed, int repeat);
int offeredRate(const QJsonObject &workload);
QJsonObject message(quint64 seed, int repeat, int index, const QString &corpus, int size,
                    const QString &scenario = {}, int devices = 1);
} // namespace benchmark
