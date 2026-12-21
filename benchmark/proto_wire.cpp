#include "wire.h"
#include "transport.pb.h"
#include <QJsonArray>
#include <stdexcept>

namespace benchmark::codec {
kohmar::codec::v1::Envelope envelope(const QJsonObject &source);
QJsonObject logicalMessage(const kohmar::codec::v1::Envelope &message);
} // namespace benchmark::codec

namespace benchmark::wire {
namespace {
namespace pb = kohmar::transport::v1;

std::string text(const QJsonObject &row, const QString &name) { return row[name].toString().toStdString(); }

QJsonObject receipt(const pb::Receipt &r) {
  if (!r.has_correlation_id() || !r.has_content_sha256() || !r.has_send_index())
    throw std::invalid_argument("receipt");
  return {{"correlation_id", QString::fromStdString(r.correlation_id())},
          {"content_sha256", QString::fromStdString(r.content_sha256())},
          {"send_index", qint64(r.send_index())}};
}

void encodeState(const QJsonObject &row, pb::Result &result) {
  if (!row.contains("state_version"))
    return;
  result.set_state_version(row["state_version"].toString().toULongLong());
  for (const auto &item : row["rules"].toArray()) {
    const auto rule = item.toObject();
    auto *output = result.add_rules();
    output->set_rule_id(rule["rule_id"].toInt());
    output->set_priority(rule["priority"].toInt());
    output->set_enabled(rule["enabled"].toBool());
  }
  for (const auto &item : row["cells"].toArray()) {
    const auto cell = item.toObject();
    auto *output = result.add_cells();
    output->set_row(cell["row"].toInt());
    output->set_column(cell["column"].toInt());
    for (const auto &weight : cell["weights_milli"].toArray())
      output->add_weights_milli(weight.toInt());
  }
}

void decodeState(const pb::Result &result, QJsonObject &row) {
  if (!result.has_state_version()) {
    if (result.rules_size() || result.cells_size())
      throw std::invalid_argument("state_version");
    return;
  }
  QJsonArray rules, cells;
  for (const auto &rule : result.rules()) {
    if (!rule.has_rule_id() || !rule.has_priority() || !rule.has_enabled() || rule.has_version() ||
        rule.has_pad())
      throw std::invalid_argument("rule_state");
    rules.append(QJsonObject{{"rule_id", qint64(rule.rule_id())},
                             {"priority", qint64(rule.priority())},
                             {"enabled", rule.enabled()}});
  }
  for (const auto &cell : result.cells()) {
    if (!cell.has_row() || !cell.has_column() || cell.weights_milli_size() != 8 || cell.has_pad())
      throw std::invalid_argument("cell_state");
    QJsonArray weights;
    for (int weight : cell.weights_milli())
      weights.append(weight);
    cells.append(QJsonObject{
        {"row", qint64(cell.row())}, {"column", qint64(cell.column())}, {"weights_milli", weights}});
  }
  row.insert("state_version", QString::number(result.state_version()));
  row.insert("rules", rules);
  row.insert("cells", cells);
}
} // namespace

QByteArray encode(const QJsonObject &request) {
  pb::Request out;
  out.set_version(request["version"].toInt());
  out.set_device_id(text(request, "device_id"));
  out.set_boot_id(text(request, "boot_id"));
  out.set_snapshot_sequence(request["snapshot_sequence"].toString().toULongLong());
  out.set_observed_at(text(request, "observed_at"));
  const auto snapshot = request["snapshot"].toObject();
  out.set_dropped_events(snapshot["dropped_events"].toString().toULongLong());
  out.set_command_journal_available(snapshot["command_journal_available"].toBool());
  for (const auto &item : request["capabilities"].toArray())
    out.add_capabilities(item.toString().toStdString());
  auto *batch = out.mutable_batch();
  for (const auto &item : request["events"].toArray()) {
    const auto row = item.toObject();
    auto *event = batch->add_events();
    event->set_sequence(row["sequence"].toString().toULongLong());
    event->set_send_index(row["send_index"].toInt());
    event->set_type(text(row, "type"));
    event->set_phase(text(row, "phase"));
    event->set_observed_at(text(row, "observed_at"));
    *event->mutable_benchmark() = codec::envelope(row["benchmark"].toObject());
  }
  for (const auto &item : request["results"].toArray()) {
    const auto row = item.toObject();
    auto *result = out.add_results();
    result->set_command_id(text(row, "command_id"));
    result->set_status(text(row, "status"));
    auto *ack = result->mutable_receipt();
    ack->set_correlation_id(text(row, "correlation_id"));
    ack->set_content_sha256(text(row, "content_sha256"));
    ack->set_send_index(row["send_index"].toInt());
    encodeState(row, *result);
  }
  return QByteArray::fromStdString(out.SerializeAsString());
}

QJsonObject decode(const QByteArray &response) {
  pb::Reply in;
  if (!in.ParseFromArray(response.constData(), int(response.size())) || !in.has_version() ||
      !in.has_boot_id() || !in.has_ack_sequence() || in.commands_size() > 1 || in.receipts_size() > 64 ||
      in.result_ack_size() > 1)
    return {};
  in.DiscardUnknownFields();
  if (in.SerializeAsString() != response.toStdString())
    return {};
  QJsonArray receipts, commands, results;
  for (const auto &r : in.receipts())
    receipts.append(receipt(r));
  for (const auto &r : in.result_ack()) {
    auto row = receipt(r.receipt());
    row.insert("command_id", QString::fromStdString(r.command_id()));
    row.insert("status", QString::fromStdString(r.status()));
    decodeState(r, row);
    results.append(row);
  }
  for (const auto &c : in.commands()) {
    if (!c.has_send_index() || !c.has_benchmark())
      return {};
    commands.append(QJsonObject{{"command_id", QString::fromStdString(c.command_id())},
                                {"device_id", QString::fromStdString(c.device_id())},
                                {"type", QString::fromStdString(c.type())},
                                {"send_index", qint64(c.send_index())},
                                {"benchmark", codec::logicalMessage(c.benchmark())}});
  }
  return {{"version", qint64(in.version())},
          {"boot_id", QString::fromStdString(in.boot_id())},
          {"ack_sequence", QString::number(in.ack_sequence())},
          {"receipts", receipts},
          {"commands", commands},
          {"result_ack", results}};
}

qsizetype encodedSize(const QJsonObject &logical) {
  return qsizetype(codec::envelope(logical).ByteSizeLong());
}
} // namespace benchmark::wire
