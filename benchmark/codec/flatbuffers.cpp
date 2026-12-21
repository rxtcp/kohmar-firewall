#include "codec.h"
#include "../contract.h"
#include "messages_generated.h"
#include <QJsonArray>
#include <bit>
#include <optional>
#include <utility>
#include <vector>

namespace benchmark::codec {
namespace {
namespace fb = org::kohmar::agent::flat;
constexpr size_t maxFields = 24;
constexpr size_t weightsCount = 8;

enum class Kind { Unsigned64, Signed32, UInt32, Boolean, Text, Bytes, Weights };

Kind kind(fb::Field field) {
  switch (field) {
  case fb::Field::alert_id:
  case fb::Field::expected_version:
  case fb::Field::packets:
  case fb::Field::version:
    return Kind::Unsigned64;
  case fb::Field::rule_id:
    return Kind::Signed32;
  case fb::Field::column:
  case fb::Field::cpu_milli_pct:
  case fb::Field::priority:
  case fb::Field::row:
  case fb::Field::score_milli:
    return Kind::UInt32;
  case fb::Field::enabled:
  case fb::Field::capture_active:
    return Kind::Boolean;
  case fb::Field::hex:
    return Kind::Bytes;
  case fb::Field::weights_milli:
    return Kind::Weights;
  case fb::Field::command_id:
  case fb::Field::detector:
  case fb::Field::label:
  case fb::Field::pad:
  case fb::Field::policy_action:
  case fb::Field::status:
  case fb::Field::type:
    return Kind::Text;
  default:
    throw std::invalid_argument("flatbuffers_field");
  }
}

template <typename Enum> Enum number(QStringView key, const char *const *names, Enum last) {
  for (int id = 1; id <= static_cast<int>(last); ++id)
    if (key == QLatin1StringView(names[id]))
      return static_cast<Enum>(id);
  throw std::invalid_argument("flatbuffers_field");
}

struct Value {
  fb::Field field;
  quint64 scalar{};
  QByteArray data;
  std::vector<int32_t> weights;
};

struct Input {
  explicit Input(const QJsonObject &logical)
      : schemaVersion(logical["schema_version"].toInt()),
        corpus(number(logical["corpus"].toString(), fb::EnumNamesCorpus(), fb::Corpus::MAX)),
        source(logical["source_id"].toString().toUtf8()), stream(logical["stream_id"].toString().toUtf8()),
        sequence(logical["sequence"].toString().toULongLong()),
        correlation(logical["correlation_id"].toString().toUtf8()), payload(logical["payload_bytes"].toInt()),
        actual(logical["actual_bytes"].toInt()), checksum(logical["content_sha256"].toString().toUtf8()) {
    const auto body = logical["body"].toObject();
    for (const auto &key : body.keys()) {
      Value entry{number(key, fb::EnumNamesField(), fb::Field::MAX), 0, {}, {}};
      const auto item = body[key];
      switch (kind(entry.field)) {
      case Kind::Unsigned64:
        entry.scalar = item.toString().toULongLong();
        break;
      case Kind::UInt32:
      case Kind::Signed32:
        entry.scalar = static_cast<quint64>(item.toInteger());
        break;
      case Kind::Boolean:
        entry.scalar = item.toBool();
        break;
      case Kind::Text:
        entry.data = item.toString().toUtf8();
        break;
      case Kind::Bytes:
        entry.data = QByteArray::fromHex(item.toString().toLatin1());
        break;
      case Kind::Weights:
        for (auto weight : item.toArray())
          entry.weights.push_back(weight.toInt());
        break;
      }
      fields.push_back(std::move(entry));
    }
  }

  uint32_t schemaVersion;
  fb::Corpus corpus;
  QByteArray source;
  QByteArray stream;
  quint64 sequence;
  QByteArray correlation;
  uint32_t payload;
  uint32_t actual;
  QByteArray checksum;
  std::vector<Value> fields;
};

flatbuffers::Offset<flatbuffers::String> string(flatbuffers::FlatBufferBuilder &builder,
                                                const QByteArray &value) {
  return builder.CreateString(value.constData(), value.size());
}

QByteArrayView write(flatbuffers::FlatBufferBuilder &builder, const Input &input) {
  const auto source = string(builder, input.source);
  const auto stream = string(builder, input.stream);
  const auto correlation = string(builder, input.correlation);
  const auto checksum = string(builder, input.checksum);
  std::vector<flatbuffers::Offset<fb::Value>> fields;
  fields.reserve(input.fields.size());
  for (const auto &field : input.fields) {
    flatbuffers::Offset<flatbuffers::String> text;
    flatbuffers::Offset<flatbuffers::Vector<uint8_t>> octets;
    flatbuffers::Offset<flatbuffers::Vector<int32_t>> weights;
    const auto type = kind(field.field);
    if (type == Kind::Text)
      text = string(builder, field.data);
    else if (type == Kind::Bytes)
      octets =
          builder.CreateVector(reinterpret_cast<const uint8_t *>(field.data.constData()), field.data.size());
    else if (type == Kind::Weights)
      weights = builder.CreateVector(field.weights);
    fb::ValueBuilder entry(builder);
    entry.add_scalar(field.scalar);
    entry.add_weights(weights);
    entry.add_octets(octets);
    entry.add_text(text);
    entry.add_field(field.field);
    fields.push_back(entry.Finish());
  }
  const auto body = builder.CreateVector(fields);
  fb::EnvelopeBuilder envelope(builder);
  envelope.add_sequence(input.sequence);
  envelope.add_body(body);
  envelope.add_content_sha256(checksum);
  envelope.add_actual_bytes(input.actual);
  envelope.add_payload_bytes(input.payload);
  envelope.add_correlation_id(correlation);
  envelope.add_stream_id(stream);
  envelope.add_source_id(source);
  envelope.add_schema_version(input.schemaVersion);
  envelope.add_corpus(input.corpus);
  fb::FinishEnvelopeBuffer(builder, envelope.Finish());
  return {reinterpret_cast<const char *>(builder.GetBufferPointer()), qsizetype(builder.GetSize())};
}

QString text(const flatbuffers::String *data) {
  if (!data)
    throw std::invalid_argument("flatbuffers_required");
  return QString::fromUtf8(data->c_str(), data->size());
}

QJsonValue value(const fb::Value &entry) {
  switch (kind(entry.field())) {
  case Kind::Unsigned64:
    return QString::number(entry.scalar());
  case Kind::Signed32:
    return qint64(std::bit_cast<int64_t>(entry.scalar()));
  case Kind::UInt32:
    if (entry.scalar() > UINT32_MAX)
      throw std::invalid_argument("flatbuffers_integer");
    return static_cast<qint64>(entry.scalar());
  case Kind::Boolean:
    if (entry.scalar() > 1)
      throw std::invalid_argument("flatbuffers_bool");
    return bool(entry.scalar());
  case Kind::Text:
    return text(entry.text());
  case Kind::Bytes: {
    const auto *bytes = entry.octets();
    if (!bytes || bytes->size() > 65536)
      throw std::invalid_argument("flatbuffers_length");
    return QString::fromLatin1(
        QByteArrayView(reinterpret_cast<const char *>(bytes->data()), bytes->size()).toByteArray().toHex());
  }
  case Kind::Weights: {
    const auto *weights = entry.weights();
    if (!weights || weights->size() != weightsCount)
      throw std::invalid_argument("flatbuffers_length");
    QJsonArray result;
    for (auto item : *weights)
      result.append(item);
    return result;
  }
  }
  throw std::invalid_argument("flatbuffers_type");
}

const fb::Envelope &view(QByteArrayView frame) { return *fb::GetEnvelope(frame.data()); }

QJsonObject extract(QByteArrayView frame) {
  const auto &data = view(frame);
  if (!data.schema_version() || !data.corpus() || !data.sequence() || !data.payload_bytes() ||
      !data.actual_bytes() || !data.body() || data.body()->size() > maxFields)
    throw std::invalid_argument("flatbuffers_required");
  const auto corpus = *data.corpus();
  if (corpus < fb::Corpus::empty || corpus > fb::Corpus::MAX)
    throw std::invalid_argument("flatbuffers_corpus");
  QJsonObject body;
  for (const auto *entry : *data.body()) {
    const auto item = value(*entry);
    const auto key = QString::fromLatin1(fb::EnumNameField(entry->field()));
    if (body.contains(key))
      throw std::invalid_argument("duplicate");
    body.insert(key, item);
  }
  return {{"schema_version", qint64(*data.schema_version())},
          {"corpus", QString::fromLatin1(fb::EnumNameCorpus(corpus))},
          {"source_id", text(data.source_id())},
          {"stream_id", text(data.stream_id())},
          {"sequence", QString::number(*data.sequence())},
          {"correlation_id", text(data.correlation_id())},
          {"payload_bytes", qint64(*data.payload_bytes())},
          {"actual_bytes", qint64(*data.actual_bytes())},
          {"content_sha256", text(data.content_sha256())},
          {"body", body}};
}

class FlatBuffersCodec final : public Codec {
  std::optional<Input> input;
  flatbuffers::FlatBufferBuilder builder;

public:
  void prepare(const QJsonObject &logical) override { input.emplace(logical); }

  QByteArrayView encode(bool reuse) override {
    if (reuse)
      builder.Clear();
    else
      builder = flatbuffers::FlatBufferBuilder();
    return write(builder, *input);
  }

  bool supportsInspection() const override { return true; }

  void validate(QByteArrayView frame) const override {
    flatbuffers::Verifier::Options options;
    options.max_depth = 8;
    options.max_tables = maxFields + 1;
    flatbuffers::Verifier verifier(reinterpret_cast<const uint8_t *>(frame.data()), frame.size(), options);
    if (!fb::VerifyEnvelopeBuffer(verifier))
      throw std::invalid_argument("flatbuffers");
    const auto &data = view(frame);
    if (!data.schema_version() || !data.corpus() || !data.sequence() || !data.payload_bytes() ||
        !data.actual_bytes() || data.body()->size() > maxFields)
      throw std::invalid_argument("flatbuffers");
    for (const auto *entry : *data.body()) {
      if (entry->field() == fb::Field::unknown || (entry->octets() && entry->octets()->size() > 65536) ||
          (entry->weights() && entry->weights()->size() != weightsCount))
        throw std::invalid_argument("flatbuffers");
    }
  }

  quint64 readFields(QByteArrayView frame) const override {
    const auto &data = view(frame);
    return *data.sequence() ^ (quint64(*data.payload_bytes()) << 32) ^ *data.actual_bytes();
  }

  quint64 materialize(QByteArrayView frame) const override {
    const auto checksum = extract(frame)["content_sha256"].toString();
    if (checksum.size() != 64)
      throw std::invalid_argument("checksum");
    return checksum[0].unicode();
  }

  QByteArray logical(const QByteArray &frame) const override {
    validate(frame);
    const auto logical = extract(frame);
    flatbuffers::FlatBufferBuilder normalized;
    if (write(normalized, Input(logical)) != frame)
      throw std::invalid_argument("noncanonical_flatbuffers");
    return canonical(logical);
  }
};
} // namespace

std::unique_ptr<Codec> makeCodec(const QString &id) {
  if (id != "K05")
    throw std::invalid_argument("codec");
  return std::make_unique<FlatBuffersCodec>();
}
} // namespace benchmark::codec
