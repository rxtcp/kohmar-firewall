#include "codec.h"
#include "../contract.h"
#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>
#include <stdexcept>

namespace benchmark::codec {
namespace {
rapidjson::Document parse(QByteArrayView data) {
  rapidjson::Document value;
  value.Parse<rapidjson::kParseValidateEncodingFlag | rapidjson::kParseIterativeFlag>(data.data(),
                                                                                      data.size());
  if (value.HasParseError() || !value.IsObject())
    throw std::invalid_argument("json");
  return value;
}

class JsonCodec final : public Codec {
  rapidjson::Document value;
  rapidjson::StringBuffer buffer;

public:
  void prepare(const QJsonObject &logical) override { value = parse(canonical(logical)); }

  QByteArrayView encode(bool reuse) override {
    if (reuse)
      buffer.Clear();
    else
      buffer = rapidjson::StringBuffer();
    rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
    if (!value.Accept(writer))
      throw std::invalid_argument("encode");
    return {buffer.GetString(), static_cast<qsizetype>(buffer.GetSize())};
  }

  quint64 materialize(QByteArrayView frame) const override {
    auto parsed = parse(frame);
    auto field = parsed.FindMember("content_sha256");
    if (field == parsed.MemberEnd() || !field->value.IsString() || field->value.GetStringLength() != 64)
      throw std::invalid_argument("checksum");
    return static_cast<unsigned char>(field->value.GetString()[0]);
  }

  QByteArray logical(const QByteArray &frame) const override {
    auto parsed = parse(frame);
    rapidjson::StringBuffer normalized;
    rapidjson::Writer<rapidjson::StringBuffer> writer(normalized);
    if (!parsed.Accept(writer))
      throw std::invalid_argument("decode");
    return {normalized.GetString(), static_cast<qsizetype>(normalized.GetSize())};
  }
};
} // namespace
std::unique_ptr<Codec> makeCodec(const QString &id) {
  if (id != "K01")
    throw std::invalid_argument("codec");
  return std::make_unique<JsonCodec>();
}
} // namespace benchmark::codec
