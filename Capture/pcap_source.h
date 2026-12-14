#ifndef ADS_PCAP_SOURCE_H
#define ADS_PCAP_SOURCE_H

#include "packet_replay.h"

#include <QFile>
#include <expected>
#include <optional>

namespace capture {
class PcapSource {
public:
  struct Record {
    std::uint64_t index;
    std::uint64_t timestampNs;
    QByteArray frame;
    std::size_t ipOffset = 0;
    std::optional<PacketSkip> skip;

    std::span<const char> ipv4() const {
      return std::span(frame.constData(), static_cast<std::size_t>(frame.size())).subspan(ipOffset);
    }
  };

  explicit PcapSource(const QString &path) : file(path) {}
  std::expected<void, QString> open();
  std::expected<std::optional<Record>, QString> next();
  unsigned linkType() const { return link; }
  bool nanosecondPrecision() const { return nanos; }

private:
  void locateIpv4(Record &record) const;
  QString diagnostic(const QString &message, qint64 offset, std::uint64_t index = 0) const;
  unsigned decode(const char *bytes) const;

  QFile file;
  std::uint64_t recordIndex = 0;
  unsigned link = 0;
  unsigned snapLength = 0;
  bool littleEndian = false;
  bool nanos = false;
};
} // namespace capture

#endif
