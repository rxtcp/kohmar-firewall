#include "pcap_source.h"

#include <QFileInfo>
#include <QtEndian>

namespace capture {
namespace {
constexpr unsigned ethernet = 1;
constexpr unsigned rawIp = 101;
constexpr unsigned cookedV1 = 113;
constexpr unsigned rawIpv4 = 228;
constexpr unsigned rawIpv6 = 229;
constexpr unsigned cookedV2 = 276;
constexpr unsigned maxFrameSize = 16 * 1024 * 1024;
} // namespace

QString PcapSource::diagnostic(const QString &message, qint64 offset, std::uint64_t index) const {
  const auto position = index ? QStringLiteral("record %1, byte %2").arg(index).arg(offset)
                              : QStringLiteral("byte %1").arg(offset);
  return QStringLiteral("%1 (%2): %3").arg(file.fileName(), position, message);
}

unsigned PcapSource::decode(const char *bytes) const {
  return littleEndian ? qFromLittleEndian<quint32>(bytes) : qFromBigEndian<quint32>(bytes);
}

std::expected<void, QString> PcapSource::open() {
  if (!QFileInfo(file.fileName()).isFile())
    return std::unexpected(diagnostic("Expected a regular PCAP file", 0));
  if (!file.open(QIODevice::ReadOnly))
    return std::unexpected(diagnostic(file.errorString(), 0));
  const auto header = file.read(24);
  if (header.size() != 24)
    return std::unexpected(diagnostic("Incomplete PCAP header", 0));
  switch (qFromBigEndian<quint32>(header.constData())) {
  case 0xa1b2c3d4:
    break;
  case 0xd4c3b2a1:
    littleEndian = true;
    break;
  case 0xa1b23c4d:
    nanos = true;
    break;
  case 0x4d3cb2a1:
    littleEndian = nanos = true;
    break;
  default:
    return std::unexpected(diagnostic("Expected classic PCAP", 0));
  }
  const auto version = decode(header.constData() + 4);
  if (version != (littleEndian ? 0x00040002u : 0x00020004u))
    return std::unexpected(diagnostic("Unsupported PCAP version", 4));
  snapLength = decode(header.constData() + 16);
  if (!snapLength)
    return std::unexpected(diagnostic("Invalid PCAP snap length", 16));
  link = decode(header.constData() + 20) & 0xffff;
  switch (link) {
  case ethernet:
  case rawIp:
  case rawIpv4:
  case rawIpv6:
  case cookedV1:
  case cookedV2:
    return {};
  default:
    return std::unexpected(diagnostic(QStringLiteral("Unsupported link type %1").arg(link), 20));
  }
}

std::expected<std::optional<PcapSource::Record>, QString> PcapSource::next() {
  const auto offset = file.pos();
  const auto header = file.read(16);
  if (header.isEmpty() && file.error() == QFile::NoError && file.atEnd())
    return std::nullopt;
  ++recordIndex;
  if (header.size() != 16)
    return std::unexpected(diagnostic("Incomplete PCAP record header", offset, recordIndex));
  const auto seconds = decode(header.constData());
  const auto fraction = decode(header.constData() + 4);
  const auto length = decode(header.constData() + 8);
  const auto wireLength = decode(header.constData() + 12);
  if (fraction >= (nanos ? 1'000'000'000u : 1'000'000u) || length > maxFrameSize)
    return std::unexpected(diagnostic("Invalid PCAP timestamp or record size", offset, recordIndex));
  const auto timestamp =
      std::uint64_t(seconds) * 1'000'000'000 + std::uint64_t(fraction) * (nanos ? 1 : 1000);
  Record record{recordIndex, timestamp, file.read(length), 0, std::nullopt};
  if (record.frame.size() != length)
    return std::unexpected(diagnostic("Incomplete PCAP record data", offset, recordIndex));
  if (length > wireLength || length > snapLength)
    record.skip = PacketSkip::Malformed;
  else
    locateIpv4(record);
  return record;
}

void PcapSource::locateIpv4(Record &record) const {
  const auto bytes = record.ipv4();
  std::size_t protocolOffset = 0;
  switch (link) {
  case rawIpv4:
    return;
  case rawIp:
    if (bytes.empty())
      record.skip = PacketSkip::Truncated;
    else if ((static_cast<unsigned char>(bytes.front()) >> 4) != 4)
      record.skip = PacketSkip::NonIpv4;
    return;
  case rawIpv6:
    record.skip = PacketSkip::NonIpv4;
    return;
  case ethernet:
    protocolOffset = 12;
    record.ipOffset = 14;
    break;
  case cookedV1:
    protocolOffset = 14;
    record.ipOffset = 16;
    break;
  case cookedV2:
    record.ipOffset = 20;
    break;
  }
  if (bytes.size() < record.ipOffset) {
    record.skip = PacketSkip::Truncated;
    return;
  }

  auto protocol = qFromBigEndian<quint16>(bytes.data() + protocolOffset);
  while (protocol == 0x8100 || protocol == 0x88a8 || protocol == 0x9100) {
    if (bytes.size() - record.ipOffset < 4) {
      record.skip = PacketSkip::Truncated;
      return;
    }
    protocol = qFromBigEndian<quint16>(bytes.data() + record.ipOffset + 2);
    record.ipOffset += 4;
  }
  if (protocol != 0x0800)
    record.skip = PacketSkip::NonIpv4;
}
} // namespace capture
