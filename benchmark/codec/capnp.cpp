#include "codec.h"
#include "../contract.h"
#include "messages.capnp.h"
#include <QJsonArray>
#include <QtEndian>
#include <capnp/serialize.h>
#include <cstring>
#include <optional>
#include <type_traits>
#include <variant>
#include <vector>

namespace benchmark::codec {
namespace {
constexpr uint32_t maxFields = 16;
constexpr uint32_t weightCount = 8;
constexpr uint32_t maxOctets = 65536;
constexpr size_t wordBytes = sizeof(capnp::word);
constexpr size_t traversalWords = maxFrame / wordBytes;
constexpr int nesting = 8;

struct Text {
  QByteArray bytes;
};

using Value = std::variant<Text, quint64, int, bool, QByteArray, std::vector<int>>;
struct Field {
  QByteArray name;
  Value value;
};

Value value(QStringView name, const QJsonValue &item) {
  if (name == u"alert_id" || name == u"expected_version" || name == u"packets" || name == u"version")
    return item.toString().toULongLong();
  if (name == u"hex")
    return QByteArray::fromHex(item.toString().toLatin1());
  if (item.isArray()) {
    std::vector<int> weights;
    for (auto number : item.toArray())
      weights.push_back(number.toInt());
    return weights;
  }
  if (item.isBool())
    return item.toBool();
  if (item.isString())
    return Text{item.toString().toUtf8()};
  return item.toInt();
}

struct Input {
  explicit Input(const QJsonObject &logical)
      : version(logical["schema_version"].toInt()), corpus(logical["corpus"].toString().toUtf8()),
        source(logical["source_id"].toString().toUtf8()), stream(logical["stream_id"].toString().toUtf8()),
        sequence(logical["sequence"].toString().toULongLong()),
        correlation(logical["correlation_id"].toString().toUtf8()), payload(logical["payload_bytes"].toInt()),
        actual(logical["actual_bytes"].toInt()), checksum(logical["content_sha256"].toString().toUtf8()) {
    const auto body = logical["body"].toObject();
    for (const auto &name : body.keys())
      fields.push_back({name.toUtf8(), value(name, body[name])});
  }

  uint32_t version;
  QByteArray corpus;
  QByteArray source;
  QByteArray stream;
  quint64 sequence;
  QByteArray correlation;
  uint32_t payload;
  uint32_t actual;
  QByteArray checksum;
  std::vector<Field> fields;

  size_t reserveWords() const { return (payload + wordBytes - 1) / wordBytes + 512; }
};

kj::StringPtr text(const QByteArray &bytes) { return {bytes.constData(), size_t(bytes.size())}; }

QString text(capnp::Text::Reader bytes) { return QString::fromUtf8(bytes.begin(), bytes.size()); }

void fill(capwire::Field::Builder builder, const Field &field) {
  builder.setName(text(field.name));
  std::visit(
      [&](const auto &item) {
        using T = std::remove_cvref_t<decltype(item)>;
        if constexpr (std::is_same_v<T, Text>) {
          builder.setText(text(item.bytes));
        } else if constexpr (std::is_same_v<T, quint64>) {
          builder.setExactUnsigned(item);
        } else if constexpr (std::is_same_v<T, int>) {
          builder.setInteger(item);
        } else if constexpr (std::is_same_v<T, bool>) {
          builder.setFlag(item);
        } else if constexpr (std::is_same_v<T, QByteArray>) {
          builder.setOctets({reinterpret_cast<const kj::byte *>(item.constData()), size_t(item.size())});
        } else {
          auto weights = builder.initWeights(item.size());
          for (size_t i = 0; i < item.size(); ++i)
            weights.set(i, item[i]);
        }
      },
      field.value);
}

QByteArrayView write(capnp::MessageBuilder &builder, const Input &input, QByteArray &buffer) {
  auto root = builder.initRoot<capwire::Envelope>();
  root.setSchemaVersion(input.version);
  root.setCorpus(text(input.corpus));
  root.setSourceId(text(input.source));
  root.setStreamId(text(input.stream));
  root.setSequence(input.sequence);
  root.setCorrelationId(text(input.correlation));
  root.setPayloadBytes(input.payload);
  root.setActualBytes(input.actual);
  root.setContentSha256(text(input.checksum));
  auto body = root.initBody(input.fields.size());
  for (size_t i = 0; i < input.fields.size(); ++i)
    fill(body[i], input.fields[i]);
  const auto segments = builder.getSegmentsForOutput();
  if (segments.size() != 1 || segments[0].size() >= traversalWords)
    throw std::invalid_argument("capnp_segment");
  const auto segment = segments[0].asBytes();
  buffer.resizeForOverwrite(wordBytes + segment.size());
  // Standard unpacked stream framing for a single segment.
  qToLittleEndian<uint32_t>(0, buffer.data());
  qToLittleEndian<uint32_t>(segments[0].size(), buffer.data() + sizeof(uint32_t));
  std::memcpy(buffer.data() + wordBytes, segment.begin(), segment.size());
  return buffer;
}

template <typename Read> auto read(QByteArrayView frame, Read access) {
  if (frame.size() < qsizetype(2 * wordBytes) || frame.size() > maxFrame || frame.size() % wordBytes ||
      reinterpret_cast<uintptr_t>(frame.data()) % alignof(capnp::word) ||
      qFromLittleEndian<uint32_t>(frame.data()) != 0 ||
      qFromLittleEndian<uint32_t>(frame.data() + sizeof(uint32_t)) != frame.size() / wordBytes - 1)
    throw std::invalid_argument("capnp_segment");
  capnp::ReaderOptions options;
  options.traversalLimitInWords = traversalWords;
  options.nestingLimit = nesting;
  try {
    const kj::ArrayPtr words(reinterpret_cast<const capnp::word *>(frame.data()), frame.size() / wordBytes);
    capnp::FlatArrayMessageReader reader(words, options);
    return access(reader.getRoot<capwire::Envelope>());
  } catch (const kj::Exception &) {
    throw std::invalid_argument("capnp");
  }
}

// Touch the entire supported structure through the bounded reader without allocating a logical tree.
void structural(capwire::Envelope::Reader root) {
  if (root.getPayloadBytes() > maxOctets || root.getActualBytes() > maxOctets)
    throw std::invalid_argument("capnp_length");
  if (root.getCorpus().size() == 0 || root.getSourceId().size() == 0 || root.getStreamId().size() == 0 ||
      root.getCorrelationId().size() == 0 || root.getContentSha256().size() != 64 || !root.hasBody())
    throw std::invalid_argument("capnp_required");
  const auto body = root.getBody();
  if (body.size() > maxFields)
    throw std::invalid_argument("capnp_length");
  for (auto field : body) {
    if (field.getName().size() == 0)
      throw std::invalid_argument("capnp_required");
    switch (field.which()) {
    case capwire::Field::TEXT:
      if (!field.hasText() || field.getText().size() > maxOctets)
        throw std::invalid_argument("capnp_length");
      break;
    case capwire::Field::OCTETS:
      if (!field.hasOctets() || field.getOctets().size() > maxOctets)
        throw std::invalid_argument("capnp_length");
      break;
    case capwire::Field::WEIGHTS:
      if (field.getWeights().size() != weightCount)
        throw std::invalid_argument("capnp_length");
      break;
    case capwire::Field::EXACT_UNSIGNED:
    case capwire::Field::INTEGER:
    case capwire::Field::FLAG:
      break;
    default:
      throw std::invalid_argument("capnp_union");
    }
  }
}

QJsonValue readValue(capwire::Field::Reader item) {
  switch (item.which()) {
  case capwire::Field::TEXT:
    return text(item.getText());
  case capwire::Field::EXACT_UNSIGNED:
    return QString::number(item.getExactUnsigned());
  case capwire::Field::INTEGER:
    return item.getInteger();
  case capwire::Field::FLAG:
    return item.getFlag();
  case capwire::Field::OCTETS: {
    const auto bytes = item.getOctets();
    return QString::fromLatin1(
        QByteArray::fromRawData(reinterpret_cast<const char *>(bytes.begin()), bytes.size()).toHex());
  }
  case capwire::Field::WEIGHTS: {
    QJsonArray weights;
    for (auto weight : item.getWeights())
      weights.append(weight);
    return weights;
  }
  }
  throw std::invalid_argument("capnp_union");
}

QJsonObject extract(capwire::Envelope::Reader root) {
  QJsonObject body;
  for (auto item : root.getBody()) {
    const auto key = text(item.getName());
    if (body.contains(key))
      throw std::invalid_argument("duplicate");
    body.insert(key, readValue(item));
  }
  return {{"schema_version", qint64(root.getSchemaVersion())},
          {"corpus", text(root.getCorpus())},
          {"source_id", text(root.getSourceId())},
          {"stream_id", text(root.getStreamId())},
          {"sequence", QString::number(root.getSequence())},
          {"correlation_id", text(root.getCorrelationId())},
          {"payload_bytes", qint64(root.getPayloadBytes())},
          {"actual_bytes", qint64(root.getActualBytes())},
          {"content_sha256", text(root.getContentSha256())},
          {"body", body}};
}

class CapnpCodec final : public Codec {
  std::optional<Input> input;
  kj::Array<capnp::word> scratch;
  QByteArray buffer;

public:
  void prepare(const QJsonObject &logical) override {
    input.emplace(logical);
    scratch = kj::heapArray<capnp::word>(input->reserveWords());
    std::memset(scratch.begin(), 0, scratch.asBytes().size());
  }

  QByteArrayView encode(bool reuse) override {
    if (reuse) {
      capnp::MallocMessageBuilder builder(scratch.asPtr());
      return write(builder, *input, buffer);
    }
    buffer = QByteArray();
    capnp::MallocMessageBuilder builder(input->reserveWords());
    return write(builder, *input, buffer);
  }

  bool supportsInspection() const override { return true; }

  void validate(QByteArrayView frame) const override { read(frame, structural); }

  quint64 readFields(QByteArrayView frame) const override {
    return read(frame, [](auto root) {
      return root.getSequence() ^ (quint64(root.getPayloadBytes()) << 32) ^ root.getActualBytes();
    });
  }

  quint64 materialize(QByteArrayView frame) const override {
    return read(frame, extract)["content_sha256"].toString().at(0).unicode();
  }

  QByteArray logical(const QByteArray &frame) const override {
    const auto logical = read(frame, [](auto root) {
      structural(root);
      return extract(root);
    });
    const Input normalized(logical);
    capnp::MallocMessageBuilder builder(normalized.reserveWords());
    QByteArray bytes;
    if (write(builder, normalized, bytes) != frame)
      throw std::invalid_argument("noncanonical_capnp");
    return canonical(logical);
  }
};
} // namespace

std::unique_ptr<Codec> makeCodec(const QString &id) {
  if (id != "K06")
    throw std::invalid_argument("codec");
  return std::make_unique<CapnpCodec>();
}
} // namespace benchmark::codec
