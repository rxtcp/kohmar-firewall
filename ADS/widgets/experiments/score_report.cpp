#include "score_report.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <algorithm>
#include <cmath>
#include <limits>

namespace experiments {
namespace {

qint64 index(const QJsonValue &value) {
  const auto number = value.toDouble(-1);
  // Qt 5 JSON numbers are doubles. Restrict indices to the exact integer range.
  if (!value.isDouble() || number < 0 || number > 9007199254740991.0 || std::floor(number) != number)
    return -1;
  return static_cast<qint64>(number);
}

std::optional<qint64> time(const QJsonValue &value) {
  bool ok = false;
  const auto raw = value.toString().toLongLong(&ok);
  if (ok && raw >= 0)
    return raw;
  return {};
}

std::optional<Closure> closure(const QString &value) {
  if (value == "packet_limit")
    return Closure::Limit;
  if (value == "timeout")
    return Closure::Timeout;
  if (value == "eof")
    return Closure::Eof;
  return {};
}

QString endpoint(const QJsonObject &packet, const QString &side) {
  const auto address = packet.value(side).toString();
  const auto port = packet.value(side + "_port");
  return port.isDouble() ? address + ':' + jsonText(port) : address;
}
} // namespace

QString detectorName(Detector detector) { return detector == Detector::Pst ? "PST" : "SOM"; }

QString closureName(Closure closure) {
  switch (closure) {
  case Closure::Packet:
    return QObject::tr("Packet");
  case Closure::Limit:
    return QObject::tr("Packet limit");
  case Closure::Timeout:
    return QObject::tr("Timeout");
  case Closure::Eof:
    return QObject::tr("EOF");
  }
  return {};
}

QString runDirectory(const QString &path) {
  const QFileInfo file(path);
  return file.fileName() == "run.json" && !file.isDir() ? file.absolutePath() : file.absoluteFilePath();
}

Result<ScoreReport> readScoreReport(const QString &path, std::stop_token stop) {
  ScoreReport report;
  report.directory = runDirectory(path);
  const QDir directory(report.directory);
  const auto manifestPath = directory.filePath("run.json");
  const auto manifest = readObject(manifestPath);
  if (!manifest)
    return std::unexpected(manifest.error());
  const auto failure = [&manifestPath](const QString &message) {
    return std::unexpected(manifestPath + ": " + message);
  };
  if (manifest->value("format_version") != QJsonValue(1))
    return failure(QObject::tr("Unsupported run format version"));
  if (manifest->value("status") != QJsonValue("complete"))
    return failure(QObject::tr("Run %1. %2")
                       .arg(manifest->value("status").toString(), manifest->value("error").toString()));
  if (manifest->value("mode") != QJsonValue("score"))
    return failure(QObject::tr("Expected a score run"));
  report.manifest = *manifest;
  report.capture = manifest->value("capture_id").toString();
  const auto counts = manifest->value("counts").toObject();
  const auto records = index(counts.value("records"));
  const auto accepted = index(counts.value("accepted"));
  report.origin = time(manifest->value("first_ns"));
  const auto end = time(manifest->value("last_ns"));
  if (report.capture.isEmpty() || accepted < 0 || records < accepted ||
      (records > 0 && (!report.origin || !end || *end < *report.origin)))
    return failure(QObject::tr("Invalid capture identity, counts or time bounds"));
  if (end && report.origin)
    report.duration = *end - *report.origin;

  const auto anchor = report.origin.value_or(0);
  const auto packetsPath = directory.filePath("packets.jsonl");
  report.hasPackets = manifest->value("packets_exported").toBool();
  if (report.hasPackets && !QFileInfo::exists(packetsPath)) {
    report.packetWarning = QObject::tr("Packet export is missing: %1").arg(packetsPath);
    report.hasPackets = false;
  }
  if (report.hasPackets) {
    qint64 previousTime = anchor;
    auto loaded = readLines(packetsPath, stop, [&](const QJsonObject &row, qint64 offset) {
      const auto id = index(row.value("packet_index"));
      const auto stamp = time(row.value("timestamp_ns"));
      if (row.value("capture_id") != QJsonValue(report.capture) || id < 1 || id > records ||
          (!report.packetOffsets.empty() && id <= report.packetOffsets.back().first) || !stamp ||
          *stamp < previousTime || *stamp - anchor > report.duration ||
          row.value("src").toString().isEmpty() || row.value("dst").toString().isEmpty() ||
          index(row.value("protocol")) < 0 || index(row.value("ip_wire_bytes")) < 0)
        return false;
      previousTime = *stamp;
      report.packetOffsets.emplace_back(id, offset);
      return true;
    });
    if (!loaded)
      return std::unexpected(loaded.error());
    if (qint64(report.packetOffsets.size()) != accepted)
      return std::unexpected(packetsPath + ": " + QObject::tr("Packet count differs from run.json"));
  }

  const auto knownPacket = [&](qint64 id) {
    return id > 0 && id <= records &&
           (!report.hasPackets ||
            std::binary_search(report.packetOffsets.cbegin(), report.packetOffsets.cend(),
                               std::pair{id, qint64{}},
                               [](const auto &left, const auto &right) { return left.first < right.first; }));
  };
  const auto scoresPath = directory.filePath("scores.jsonl");
  const auto capturePrefix = report.capture.toUtf8().toHex() + ',';
  QCryptographicHash hash(QCryptographicHash::Sha256);
  auto loaded = readLines(scoresPath, stop, [&](const QJsonObject &row, qint64 offset) {
    const auto name = row.value("detector").toString();
    const bool pst = name == "pst";
    const auto reason = pst ? std::optional{Closure::Packet} : closure(row.value("reason").toString());
    const auto id = index(row.value("observation_id"));
    if ((name != "pst" && name != "som") || !reason || !knownPacket(id) ||
        row.value("capture_id") != QJsonValue(report.capture) || !row.value("alert").isBool() ||
        !row.value("score").isDouble() || !row.value("threshold").isDouble() || !report.origin ||
        report.rows.size() == size_t(std::numeric_limits<int>::max()))
      return false;
    const auto first = time(row.value(pst ? "timestamp_ns" : "first_ns"));
    const auto last = pst ? first : time(row.value("last_ns"));
    const auto closed = pst ? first : time(row.value("closed_ns"));
    if (!first || !last || !closed || *first < anchor || *last < *first || *closed < *last ||
        *closed - anchor > report.duration)
      return false;
    if (pst) {
      if (index(row.value("packet_index")) != id || index(row.value("session_id")) < 1 ||
          row.value("tcp_key").toArray().size() != 2)
        return false;
    } else {
      const auto packets = row.value("packet_indices").toArray();
      qint64 previous = 0;
      if (packets.isEmpty() || index(packets.first()) != id ||
          index(row.value("packet_count")) != packets.size())
        return false;
      for (const auto &packet : packets) {
        const auto packetId = index(packet);
        if (packetId <= previous || !knownPacket(packetId))
          return false;
        previous = packetId;
      }
    }

    auto &lane = report.lanes[pst ? 0 : 1];
    if (!lane.rows.empty()) {
      const auto &previous = report.rows[lane.rows.back()];
      if (id <= previous.id || *first - anchor < previous.first || *closed - anchor < previous.closed)
        return false;
    }
    const auto score = row.value("score").toDouble();
    const auto threshold = row.value("threshold").toDouble();
    const auto alert = row.value("alert").toBool();
    if (manifest->value("thresholds").toObject().value(name) != QJsonValue(threshold))
      return false;
    if (lane.rows.empty()) {
      lane.threshold = threshold;
      lane.low = lane.high = threshold;
    }
    lane.low = std::min(lane.low, score);
    lane.high = std::max(lane.high, score);
    const int rowNumber = int(report.rows.size());
    lane.rows.push_back(rowNumber);
    if (alert)
      lane.alerts.push_back(rowNumber);
    report.rows.push_back(
        {id, *first - anchor, *last - anchor, *closed - anchor, offset, score, threshold, *reason, alert});
    hash.addData(capturePrefix + name.toLatin1() + ',' + QByteArray::number(id) + ',' +
                 QByteArray::number(score, 'g', 17) + ',' + QByteArray::number(threshold, 'g', 17) +
                 (alert ? ",1\n" : ",0\n"));
    return true;
  });
  if (!loaded)
    return std::unexpected(loaded.error());
  for (int detector = 0; detector < 2; ++detector) {
    const QString name = detector == 0 ? "pst" : "som";
    const auto &lane = report.lanes[detector];
    if (qint64(lane.rows.size()) != index(counts.value("scores").toObject().value(name)) ||
        qint64(lane.alerts.size()) != index(counts.value("alerts").toObject().value(name)))
      return std::unexpected(scoresPath + ": " + QObject::tr("Observation counts differ from run.json"));
  }
  if (hash.result().toHex() != manifest->value("score_sha256").toString().toLatin1())
    return std::unexpected(scoresPath + ": " + QObject::tr("Score SHA-256 differs from run.json"));
  return report;
}

int ScoreReport::find(Detector detector, qint64 id) const {
  const auto &order = lanes[static_cast<int>(detector)].rows;
  const auto found = std::lower_bound(order.begin(), order.end(), id,
                                      [&](int row, qint64 value) { return rows[row].id < value; });
  return found != order.end() && rows[*found].id == id ? *found : -1;
}

Result<QString> ScoreReport::describe(int row) const {
  const auto &entry = rows.at(row);
  const QDir root(directory);
  QFile scores(root.filePath("scores.jsonl"));
  const auto fields = objectAt(scores, entry.fileOffset);
  if (!fields)
    return std::unexpected(fields.error());
  if (fields->value("capture_id") != QJsonValue(capture) ||
      index(fields->value("observation_id")) != entry.id ||
      fields->value("detector").toString() != detectorName(entry.detector()).toLower())
    return std::unexpected(scores.fileName() + ": " + QObject::tr("Observation changed after indexing"));

  QStringList details{QObject::tr("%1 • %2 #%3 • %4")
                          .arg(capture, detectorName(entry.detector()))
                          .arg(entry.id)
                          .arg(closureName(entry.closure)),
                      QObject::tr("Score %1 • Threshold %2 • %3")
                          .arg(QString::number(entry.score, 'g', 17),
                               QString::number(entry.threshold, 'g', 17),
                               entry.alert ? QObject::tr("Alert") : QObject::tr("Below threshold"))};
  QJsonArray indices;
  if (entry.detector() == Detector::Pst) {
    details << QObject::tr("Timestamp %1 ns (offset %2 ns) • TCP session %3 • Bidirectional key %4")
                   .arg(jsonText(fields->value("timestamp_ns")))
                   .arg(entry.closed)
                   .arg(jsonText(fields->value("session_id")), jsonText(fields->value("tcp_key")));
    indices.append(fields->value("packet_index"));
  } else {
    details << QObject::tr(
                   "First %1 ns (offset %2 ns) • Last %3 ns (offset %4 ns) • Closed %5 ns (offset %6 ns)")
                   .arg(jsonText(fields->value("first_ns")))
                   .arg(entry.first)
                   .arg(jsonText(fields->value("last_ns")))
                   .arg(entry.last)
                   .arg(jsonText(fields->value("closed_ns")))
                   .arg(entry.closed)
            << QObject::tr("Packets %1 • Winner %2")
                   .arg(jsonText(fields->value("packet_count")), jsonText(fields->value("winner")));
    indices = fields->value("packet_indices").toArray();
  }
  std::vector<qint64> packetIds;
  packetIds.reserve(indices.size());
  for (const auto &packet : indices) {
    packetIds.push_back(index(packet));
  }
  const auto packets = describePackets(packetIds);
  details << (packets ? *packets : packets.error());
  return details.join('\n');
}

Result<QString> ScoreReport::describePackets(const std::vector<qint64> &indices) const {
  if (!hasPackets) {
    QStringList ids;
    for (const auto id : indices)
      ids << QString::number(id);
    return (packetWarning.isEmpty() ? QObject::tr("This run has no packet metadata export.")
                                    : packetWarning) +
           '\n' + QObject::tr("Capture record indices %1").arg(ids.join(", "));
  }
  QStringList details;
  QFile packets(QDir(directory).filePath("packets.jsonl"));
  for (const auto id : indices) {
    const auto it = std::lower_bound(packetOffsets.begin(), packetOffsets.end(), id,
                                     [](const auto &item, qint64 id) { return item.first < id; });
    if (it == packetOffsets.end() || it->first != id)
      return std::unexpected(packets.fileName() + ": " + QObject::tr("Missing record %1").arg(id));
    const auto record = objectAt(packets, it->second);
    if (!record)
      return std::unexpected(record.error());
    if (record->value("capture_id") != QJsonValue(capture) || index(record->value("packet_index")) != id)
      return std::unexpected(packets.fileName() + ": " +
                             QObject::tr("Record %1 changed after indexing").arg(id));
    details << QObject::tr("#%1 • %2 ns • %3 → %4 • IP protocol %5 • %6 bytes")
                   .arg(id)
                   .arg(jsonText(record->value("timestamp_ns")), endpoint(*record, "src"),
                        endpoint(*record, "dst"), jsonText(record->value("protocol")),
                        jsonText(record->value("ip_wire_bytes")));
  }
  return details.join('\n');
}
} // namespace experiments
