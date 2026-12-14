#include "report_io.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QSaveFile>

namespace experiments {
namespace {
Result<QJsonObject> parseObject(const QByteArray &data) {
  QJsonParseError error{};
  const auto json = QJsonDocument::fromJson(data, &error);
  if (!json.isObject())
    return std::unexpected(error.error == QJsonParseError::NoError ? QObject::tr("Expected a JSON object")
                                                                   : error.errorString());
  return json.object();
}
} // namespace

Result<QJsonObject> readObject(const QString &path) {
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly))
    return std::unexpected(path + ": " + file.errorString());
  auto result = parseObject(file.readAll());
  if (file.error() != QFileDevice::NoError)
    return std::unexpected(path + ": " + file.errorString());
  if (!result)
    return std::unexpected(path + ": " + result.error());
  return result;
}

Result<void> writeObject(const QString &path, const QJsonObject &object) {
  QSaveFile file(path);
  const auto data = QJsonDocument(object).toJson();
  if (!file.open(QIODevice::WriteOnly) || file.write(data) != data.size() || !file.commit())
    return std::unexpected(path + ": " + file.errorString());
  return {};
}

Result<QJsonObject> objectAt(QFile &file, qint64 offset) {
  if (!file.isOpen() && !file.open(QIODevice::ReadOnly))
    return std::unexpected(file.fileName() + ": " + file.errorString());
  if (!file.seek(offset))
    return std::unexpected(file.fileName() + ": " + file.errorString());
  auto result = parseObject(file.readLine());
  if (!result)
    return std::unexpected(file.fileName() + ": " + result.error());
  return result;
}

Result<void> readLines(const QString &path, std::stop_token stop,
                       const std::function<bool(const QJsonObject &, qint64)> &accept) {
  QFile file(path);
  if (!file.open(QIODevice::ReadOnly))
    return std::unexpected(path + ": " + file.errorString());
  qint64 line = 0;
  while (!file.atEnd()) {
    if (stop.stop_requested())
      return std::unexpected(QObject::tr("Reading cancelled"));
    const auto offset = file.pos();
    const auto row = parseObject(file.readLine());
    ++line;
    if (!row || !accept(*row, offset))
      return std::unexpected(QObject::tr("%1, line %2: %3")
                                 .arg(path)
                                 .arg(line)
                                 .arg(row ? QObject::tr("fields do not match the report") : row.error()));
  }
  if (file.error() != QFileDevice::NoError)
    return std::unexpected(path + ": " + file.errorString());
  return {};
}

QString jsonText(const QJsonValue &value) {
  if (value.isString())
    return value.toString();
  if (value.isUndefined() || value.isNull())
    return QObject::tr("Unavailable");
  auto serialized = QJsonDocument(QJsonArray{value}).toJson(QJsonDocument::Compact);
  return QString::fromUtf8(serialized.mid(1, serialized.size() - 2));
}
} // namespace experiments
