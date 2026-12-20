#include "wire.h"
#include "contract.h"

#include <QJsonDocument>

namespace benchmark::wire {
QByteArray encode(const QJsonObject &request) {
  return QJsonDocument(request).toJson(QJsonDocument::Compact);
}

QJsonObject decode(const QByteArray &response) { return QJsonDocument::fromJson(response).object(); }

qsizetype encodedSize(const QJsonObject &logical) { return canonical(logical).size(); }
} // namespace benchmark::wire
