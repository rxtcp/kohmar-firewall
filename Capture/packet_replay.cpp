#include "packet_replay.h"
#include "../Runtime/data/ads_paths.h"
#include "packet_receiver_impl.h"

#include <QFileInfo>

namespace capture {
struct PacketReplay::State {
  State(const QString &directory, Observer callbacks)
      : receiver({}, AdsPaths(QDir(directory)), false), observer(std::move(callbacks)),
        processor(*receiver.impl) {
    processor.replayObserver = &observer;
  }

  PacketReceiver receiver;
  Observer observer;
  PacketReceiver::Impl::PacketProcessor processor;
};

PacketReplay::PacketReplay(const QString &profileDirectory, Observer observer)
    : state(std::make_unique<State>(profileDirectory, std::move(observer))) {}

PacketReplay::~PacketReplay() = default;

QString PacketReplay::error() const {
  const auto &receiver = state->receiver;
  const auto config = receiver.dataFile("ads.settings");
  if (const QFileInfo settings(config); !settings.isFile() || !settings.isReadable())
    return QStringLiteral("Cannot read %1").arg(config);
  if (!receiver.impl->settingsReadError.isEmpty())
    return receiver.impl->settingsReadError;
  if (const auto error = receiver.tcpModelError(); !error.isEmpty())
    return QStringLiteral("Cannot load PST samples in %1: %2").arg(QFileInfo(config).path(), error);
  if (const auto error = receiver.flowModelError(); !error.isEmpty())
    return QStringLiteral("%1: %2").arg(receiver.dataFile("flow.samples"), error);
  return {};
}

PacketReplay::Profile PacketReplay::profile() const {
  const auto &receiver = state->receiver;
  QStringList files{receiver.dataFile("ads.settings"), receiver.dataFile("flow.samples")};
  using TcpModels = PacketReceiver::Impl::TcpModels;
  for (const auto *name : TcpModels::names)
    files.append(receiver.dataFile(QString::fromLatin1(name) + ".samples"));
  auto settings = receiver.activeSettings().values;
  settings.tcpRules = false;
  settings.flowRules = false;
  return {settings,
          files,
          receiver.impl->flowState.metadata().dimension,
          receiver.sampleReferenceWindow(),
          receiver.impl->flow_min_count_packs_in_conn,
          TcpModels::order,
          TcpModels::scoreFloor};
}

void PacketReplay::process(ReplayPosition position, std::span<const char> ipv4) {
  auto &processor = state->processor;
  processor.replayPosition = position;
  processor.processPacket(ipv4, {}, PacketReceiver::Impl::Clock::time_point(position.elapsed));
}

void PacketReplay::skip(ReplayPosition position, PacketSkip reason) {
  auto &processor = state->processor;
  processor.replayPosition = position;
  processor.processIdle(std::nullopt, PacketReceiver::Impl::Clock::time_point(position.elapsed));
  state->observer.skipped(position, reason);
}

void PacketReplay::finish() {
  auto &processor = state->processor;
  if (processor.window.count()) {
    if (auto window = processor.finishFlowWindow(WindowClose::Eof))
      processor.publishFlowAssessment(std::move(*window));
  }
}

std::uint64_t PacketReplay::untrackedTcpOpenings() const {
  return state->receiver.impl->tcpSessions.untrackedOpenings();
}
} // namespace capture
