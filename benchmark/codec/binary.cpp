#include "codec.h"
#include "../contract.h"
#include <QJsonArray>
#include <QStringDecoder>
#include <QtEndian>
#include <array>
#include <optional>
#include <vector>

namespace benchmark::codec {
namespace {
constexpr QByteArrayView magic("K07\x01", 4);
constexpr qsizetype prefixBytes = 60;
constexpr qsizetype maxValue = 65536;
constexpr uint8_t maxFields = 16;
constexpr std::array corpora{"",        "empty",          "bytes",  "snapshot", "alert",
                             "command", "command_result", "policy", "som"};

enum class Type : uint8_t { Text = 1, Bytes, U64, I32, Bool, Weights };
struct FieldSpec {
  const char *name;
  Type type;
};
constexpr std::array fields{FieldSpec{"", Type::Text},
                            FieldSpec{"alert_id", Type::U64},
                            FieldSpec{"capture_active", Type::Bool},
                            FieldSpec{"column", Type::I32},
                            FieldSpec{"command_id", Type::Text},
                            FieldSpec{"cpu_milli_pct", Type::I32},
                            FieldSpec{"detector", Type::Text},
                            FieldSpec{"enabled", Type::Bool},
                            FieldSpec{"expected_version", Type::U64},
                            FieldSpec{"hex", Type::Bytes},
                            FieldSpec{"label", Type::Text},
                            FieldSpec{"packets", Type::U64},
                            FieldSpec{"pad", Type::Text},
                            FieldSpec{"policy_action", Type::Text},
                            FieldSpec{"priority", Type::I32},
                            FieldSpec{"row", Type::I32},
                            FieldSpec{"rule_id", Type::I32},
                            FieldSpec{"score_milli", Type::I32},
                            FieldSpec{"status", Type::Text},
                            FieldSpec{"type", Type::Text},
                            FieldSpec{"version", Type::U64},
                            FieldSpec{"weights_milli", Type::Weights}};

template <typename Number> void writeNumber(QByteArray &output, Number value) {
  std::array<char, sizeof(Number)> bytes;
  qToLittleEndian(value, bytes.data());
  output.append(bytes.data(), bytes.size());
}

class Reader {
  QByteArrayView bytes;

public:
  explicit Reader(QByteArrayView frame) : bytes(frame) {}

  QByteArrayView take(qsizetype size) {
    if (size > bytes.size())
      throw std::invalid_argument("binary_length");
    const auto value = bytes.first(size);
    bytes = bytes.sliced(size);
    return value;
  }

  template <typename Number> Number number() {
    return qFromLittleEndian<Number>(take(sizeof(Number)).data());
  }

  bool empty() const { return bytes.isEmpty(); }
};

QString text(QByteArrayView bytes) {
  QStringDecoder decoder(QStringDecoder::Utf8,
                         QStringConverter::Flag::Stateless | QStringConverter::Flag::ConvertInitialBom);
  QString value = decoder(bytes);
  if (decoder.hasError())
    throw std::invalid_argument("binary_text");
  return value;
}

QByteArray value(Type type, const QJsonValue &logical) {
  QByteArray bytes;
  switch (type) {
  case Type::Text:
    return logical.toString().toUtf8();
  case Type::Bytes:
    return QByteArray::fromHex(logical.toString().toLatin1());
  case Type::U64:
    writeNumber(bytes, logical.toString().toULongLong());
    break;
  case Type::I32:
    writeNumber(bytes, int32_t(logical.toInt()));
    break;
  case Type::Bool:
    writeNumber(bytes, uint8_t(logical.toBool()));
    break;
  case Type::Weights:
    for (auto item : logical.toArray())
      writeNumber(bytes, int32_t(item.toInt()));
    break;
  }
  return bytes;
}

QJsonValue value(Type type, QByteArrayView bytes) {
  Reader reader(bytes);
  if (type == Type::Text)
    return text(bytes);
  if (type == Type::Bytes)
    return QString::fromLatin1(bytes.toByteArray().toHex());
  QJsonValue result;
  switch (type) {
  case Type::U64:
    result = QString::number(reader.number<quint64>());
    break;
  case Type::I32:
    result = reader.number<int32_t>();
    break;
  case Type::Bool: {
    const auto flag = reader.number<uint8_t>();
    if (flag > 1)
      throw std::invalid_argument("binary_bool");
    result = flag == 1;
    break;
  }
  case Type::Weights: {
    QJsonArray weights;
    for (int i = 0; i < 8; ++i)
      weights.append(reader.number<int32_t>());
    result = weights;
    break;
  }
  default:
    throw std::invalid_argument("binary_type");
  }
  if (!reader.empty())
    throw std::invalid_argument("binary_length");
  return result;
}

struct EncodedField {
  uint8_t id;
  QByteArray bytes;
};

struct Input {
  explicit Input(const QJsonObject &logical)
      : schemaVersion(logical["schema_version"].toInt()),
        sequence(logical["sequence"].toString().toULongLong()), payload(logical["payload_bytes"].toInt()),
        actual(logical["actual_bytes"].toInt()),
        hash(QByteArray::fromHex(logical["content_sha256"].toString().toLatin1())),
        strings{logical["source_id"].toString().toUtf8(), logical["stream_id"].toString().toUtf8(),
                logical["correlation_id"].toString().toUtf8()} {
    const auto name = logical["corpus"].toString();
    for (uint8_t id = 1; id < corpora.size(); ++id) {
      if (name == QLatin1StringView(corpora[id])) {
        corpus = id;
        break;
      }
    }
    if (corpus == 0)
      throw std::invalid_argument("binary_corpus");
    const auto body = logical["body"].toObject();
    for (uint8_t id = 1; id < fields.size(); ++id) {
      const auto spec = fields[id];
      const auto key = QLatin1StringView(spec.name);
      if (body.contains(key))
        entries.push_back({id, value(spec.type, body.value(key))});
    }
    if (qsizetype(entries.size()) != body.size())
      throw std::invalid_argument("binary_field");
  }

  uint8_t schemaVersion;
  uint8_t corpus{};
  quint64 sequence;
  uint32_t payload;
  uint32_t actual;
  QByteArray hash;
  std::array<QByteArray, 3> strings;
  std::vector<EncodedField> entries;

  qsizetype size() const {
    qsizetype size = prefixBytes + 1;
    for (const auto &string : strings)
      size += 2 + string.size();
    for (const auto &entry : entries)
      size += 6 + entry.bytes.size();
    return size;
  }
};

QJsonObject extract(QByteArrayView frame) {
  Reader reader(frame);
  if (reader.take(magic.size()) != magic)
    throw std::invalid_argument("binary_version");
  if (reader.number<uint32_t>() != frame.size())
    throw std::invalid_argument("binary_length");
  const auto version = reader.number<uint8_t>();
  const auto corpus = reader.number<uint8_t>();
  if (corpus == 0 || corpus >= corpora.size() || reader.number<uint16_t>() != 0)
    throw std::invalid_argument("binary_header");
  const auto sequence = reader.number<quint64>();
  const auto payload = reader.number<uint32_t>();
  const auto actual = reader.number<uint32_t>();
  const auto checksum = QString::fromLatin1(reader.take(32).toByteArray().toHex());
  const auto source = text(reader.take(reader.number<uint16_t>()));
  const auto stream = text(reader.take(reader.number<uint16_t>()));
  const auto correlation = text(reader.take(reader.number<uint16_t>()));
  const auto count = reader.number<uint8_t>();
  if (count > maxFields)
    throw std::invalid_argument("binary_length");
  QJsonObject body;
  uint8_t previous = 0;
  for (uint8_t field = 0; field < count; ++field) {
    const auto id = reader.number<uint8_t>();
    if (id <= previous || id >= fields.size())
      throw std::invalid_argument("binary_field");
    previous = id;
    const auto spec = fields[id];
    if (reader.number<uint8_t>() != uint8_t(spec.type))
      throw std::invalid_argument("binary_type");
    const auto size = reader.number<uint32_t>();
    if (size > maxValue)
      throw std::invalid_argument("binary_length");
    body.insert(QString::fromLatin1(spec.name), value(spec.type, reader.take(size)));
  }
  if (!reader.empty())
    throw std::invalid_argument("binary_length");
  return {{"schema_version", version},
          {"corpus", QString::fromLatin1(corpora[corpus])},
          {"sequence", QString::number(sequence)},
          {"payload_bytes", qint64(payload)},
          {"actual_bytes", qint64(actual)},
          {"content_sha256", checksum},
          {"source_id", source},
          {"stream_id", stream},
          {"correlation_id", correlation},
          {"body", body}};
}

class BinaryCodec final : public Codec {
  std::optional<Input> input;
  QByteArray buffer;

public:
  void prepare(const QJsonObject &logical) override { input.emplace(logical); }

  QByteArrayView encode(bool reuse) override {
    const auto size = input->size();
    if (!reuse)
      buffer = QByteArray();
    buffer.resize(0);
    buffer.reserve(size);
    buffer.append(magic);
    writeNumber(buffer, uint32_t(size));
    writeNumber(buffer, input->schemaVersion);
    writeNumber(buffer, input->corpus);
    writeNumber(buffer, uint16_t(0));
    writeNumber(buffer, input->sequence);
    writeNumber(buffer, input->payload);
    writeNumber(buffer, input->actual);
    buffer.append(input->hash);
    for (const auto &string : input->strings) {
      writeNumber(buffer, uint16_t(string.size()));
      buffer.append(string);
    }
    writeNumber(buffer, uint8_t(input->entries.size()));
    for (const auto &entry : input->entries) {
      writeNumber(buffer, entry.id);
      writeNumber(buffer, uint8_t(fields[entry.id].type));
      writeNumber(buffer, uint32_t(entry.bytes.size()));
      buffer.append(entry.bytes);
    }
    return buffer;
  }

  quint64 materialize(QByteArrayView frame) const override {
    return extract(frame)["content_sha256"].toString().at(0).unicode();
  }

  QByteArray logical(const QByteArray &frame) const override { return canonical(extract(frame)); }
};
} // namespace

std::unique_ptr<Codec> makeCodec(const QString &id) {
  if (id != "K07")
    throw std::invalid_argument("codec");
  return std::make_unique<BinaryCodec>();
}
} // namespace benchmark::codec
