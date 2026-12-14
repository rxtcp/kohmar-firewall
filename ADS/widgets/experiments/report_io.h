#ifndef ADS_EXPERIMENT_REPORT_IO_H
#define ADS_EXPERIMENT_REPORT_IO_H

#include <QFile>
#include <QJsonObject>
#include <QString>
#include <expected>
#include <functional>
#include <stop_token>

namespace experiments {
template <class T> using Result = std::expected<T, QString>;

Result<QJsonObject> readObject(const QString &path);
Result<void> writeObject(const QString &path, const QJsonObject &object);
Result<QJsonObject> objectAt(QFile &file, qint64 offset);
Result<void> readLines(const QString &path, std::stop_token stop,
                       const std::function<bool(const QJsonObject &, qint64)> &accept);
QString jsonText(const QJsonValue &value);
} // namespace experiments
#endif
