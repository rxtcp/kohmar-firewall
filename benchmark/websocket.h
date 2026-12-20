#pragma once

#include "https.h"

namespace benchmark::websocket {
bool upgrade(QSslSocket &socket, const QByteArray &host, Clock::time_point end);
QByteArray exchange(QSslSocket &socket, const QByteArray &body, QJsonObject &trace, Clock::time_point end);
bool close(QSslSocket &socket);
} // namespace benchmark::websocket
