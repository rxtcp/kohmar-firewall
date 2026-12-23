#ifndef ADS_PACKET_REPLAY_H
#define ADS_PACKET_REPLAY_H

#include "../Detection/domain/training_state.h"
#include "../Detection/domain/detector_results.h"
#include "../Detection/domain/detection_input.h"

#include <QStringList>

#include <chrono>
#include <functional>
#include <memory>
#include <span>
#include <vector>

namespace capture {
enum class PacketSkip { NonIpv4, Truncated, Malformed, Fragment };

struct ReplayPosition {
  std::uint64_t index;
  std::chrono::nanoseconds elapsed;
};

struct ReplayPacket {
  ReplayPosition position;
  detection::Ipv4Endpoint source, destination;
  std::uint8_t protocol;
  unsigned wireLength;
};

FlowFeatures trainingFeatures(const FlowObservation &flow);

enum class WindowClose { PacketLimit, Timeout, Eof };

struct ReplayWindow {
  ReplayPosition first, last;
  std::chrono::nanoseconds closedAt;
  WindowClose reason;
  std::vector<std::uint64_t> packetIndices;
};

class PacketReplay {
public:
  struct Observer {
    std::function<void(const ReplayPacket &)> packet;
    std::function<void(ReplayPosition, PacketSkip)> skipped;
    std::function<void(ReplayPosition, std::uint64_t, const TcpObservation &)> tcp;
    std::function<void(const ReplayWindow &, const FlowObservation &)> flow;
  };

  struct Profile {
    detection::Settings settings;
    QStringList inputs;
    int flowDimension;
    int flowReferenceWindow;
    int minimumConnectionPackets;
    int pstOrder;
    double pstScoreFloor;
  };

  explicit PacketReplay(const QString &profileDirectory, Observer observer);
  ~PacketReplay();
  QString error() const;
  Profile profile() const;
  void process(ReplayPosition position, std::span<const char> ipv4);
  void skip(ReplayPosition position, PacketSkip reason);
  void finish();
  std::uint64_t untrackedTcpOpenings() const;

private:
  struct State;
  std::unique_ptr<State> state;
};
} // namespace capture

#endif
