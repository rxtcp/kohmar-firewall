#pragma once

#include <QJsonObject>
#include <memory>
#include <stdexcept>

namespace benchmark::codec {
constexpr qsizetype maxFrame = 262144;

class Codec {
public:
  virtual ~Codec() = default;
  virtual void prepare(const QJsonObject &logical) = 0;
  // Borrowed until the next write. The caller consumes the bytes in the same iteration.
  virtual QByteArrayView encode(bool reuse) = 0;
  virtual quint64 materialize(QByteArrayView frame) const = 0;
  virtual QByteArray logical(const QByteArray &frame) const = 0;
  virtual bool supportsInspection() const { return false; }
  virtual void validate(QByteArrayView) const { throw std::logic_error("validate"); }
  virtual quint64 readFields(QByteArrayView) const { throw std::logic_error("read_fields"); }
};

std::unique_ptr<Codec> makeCodec(const QString &id);
QByteArray measure(Codec &codec, const QString &id, const QByteArray &peer, const QJsonObject &expected);
QByteArray exchange(Codec &codec, bool sender, const QByteArray &peer, const QJsonObject &logical,
                    const QJsonObject &settings);
} // namespace benchmark::codec
