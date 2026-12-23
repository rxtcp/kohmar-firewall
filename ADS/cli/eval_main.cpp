#include "../../Runtime/capture_evaluation.h"
#include "../../SOM/selforganizedmap.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>
#include <QSysInfo>

#include <arpa/inet.h>
#include <csignal>
#include <iostream>

namespace {
volatile std::sig_atomic_t interrupted = 0;
void interrupt(int) { interrupted = 1; }

QString decimal(std::uint64_t value) { return QString::number(qulonglong(value)); }

QString address(std::uint32_t networkAddress) {
  char text[INET_ADDRSTRLEN]{};
  return QString::fromLatin1(inet_ntop(AF_INET, &networkAddress, text, sizeof(text)));
}

QJsonArray endpoint(const detection::Ipv4Endpoint &value) { return {address(value.address), value.port}; }

QJsonValue timestamp(std::uint64_t origin, std::chrono::nanoseconds elapsed) {
  return decimal(origin + elapsed.count());
}

QString closure(capture::WindowClose reason) {
  switch (reason) {
  case capture::WindowClose::PacketLimit:
    return QStringLiteral("packet_limit");
  case capture::WindowClose::Timeout:
    return QStringLiteral("timeout");
  case capture::WindowClose::Eof:
    return QStringLiteral("eof");
  }
  std::unreachable();
}

evaluation::OutputResult writeJson(QFileDevice &file, const QJsonObject &data) {
  const auto row = QJsonDocument(data).toJson(QJsonDocument::Compact) + '\n';
  if (file.write(row) != row.size())
    return std::unexpected(file.fileName() + ": " + file.errorString());
  return {};
}

std::expected<QJsonObject, QString> fingerprint(const QString &path) {
  QFile input(path);
  QCryptographicHash hash(QCryptographicHash::Sha256);
  if (!QFileInfo(input).isFile() || !input.open(QIODevice::ReadOnly))
    return std::unexpected(path + ": cannot open input: " + input.errorString());
  while (!input.atEnd()) {
    if (interrupted)
      return std::unexpected(QStringLiteral("Interrupted"));
    const auto block = input.read(1024 * 1024);
    if (input.error() != QFileDevice::NoError)
      return std::unexpected(path + ": cannot hash input: " + input.errorString());
    hash.addData(block);
  }
  return QJsonObject{{"path", QFileInfo(path).absoluteFilePath()},
                     {"bytes", decimal(input.size())},
                     {"sha256", QString::fromLatin1(hash.result().toHex())}};
}

QJsonObject packetFields(const QString &captureId, const capture::ReplayPacket &packet,
                         std::uint64_t origin) {
  QJsonObject row{{"capture_id", captureId},
                  {"packet_index", qint64(packet.position.index)},
                  {"timestamp_ns", timestamp(origin, packet.position.elapsed)},
                  {"src", address(packet.source.address)},
                  {"dst", address(packet.destination.address)},
                  {"protocol", packet.protocol},
                  {"ip_wire_bytes", qint64(packet.wireLength)}};
  if (packet.protocol == IPPROTO_TCP || packet.protocol == IPPROTO_UDP) {
    row["src_port"] = packet.source.port;
    row["dst_port"] = packet.destination.port;
  }
  return row;
}

QJsonObject scoreFields(const QString &captureId, const DetectorScore &score,
                        const evaluation::ScorePosition &position, std::uint64_t id, std::uint64_t origin,
                        bool alert, bool training) {
  QJsonObject row{{"capture_id", captureId},
                  {"detector", score.detector == DetectorId::Pst ? "pst" : "som"},
                  {"observation_id", qint64(id)},
                  {"score", score.output.score},
                  {"threshold", *score.policy.threshold},
                  {"alert", alert}};
  if (const auto *tcp = std::get_if<evaluation::TcpPosition>(&position)) {
    const auto &observed = std::get<TcpObservation>(score.detail);
    const auto a = endpoint(observed.source);
    const auto b = endpoint(observed.destination);
    const bool sorted = std::pair(a.at(0).toString(), observed.source.port) <=
                        std::pair(b.at(0).toString(), observed.destination.port);
    row["tcp_key"] = sorted ? QJsonArray{a, b} : QJsonArray{b, a};
    row["packet_index"] = qint64(tcp->packet.index);
    row["timestamp_ns"] = timestamp(origin, tcp->packet.elapsed);
    row["session_id"] = qint64(tcp->session);
    if (training) {
      row["training_states"] = QString::fromLatin1(observed.context + observed.states);
      row["training_predictor"] = std::to_underlying(observed.predictor);
    }
  } else {
    const auto &window = std::get<std::reference_wrapper<const capture::ReplayWindow>>(position).get();
    QJsonArray indices;
    for (const auto index : window.packetIndices)
      indices.append(qint64(index));
    row["first_ns"] = timestamp(origin, window.first.elapsed);
    row["last_ns"] = timestamp(origin, window.last.elapsed);
    row["closed_ns"] = timestamp(origin, window.closedAt);
    row["packet_count"] = indices.size();
    row["packet_indices"] = indices;
    row["reason"] = closure(window.reason);
    if (training) {
      QJsonArray coefficients;
      const auto features = capture::trainingFeatures(std::get<FlowObservation>(score.detail));
      for (const auto value : features.coefficients())
        coefficients.append(value);
      row["training_coefficients"] = coefficients;
    }
    if (score.output.winner)
      row["winner"] = *score.output.winner;
  }
  return row;
}

QJsonObject countFields(const evaluation::Counts &counts) {
  return {{"records", qint64(counts.records)},
          {"accepted", qint64(counts.accepted)},
          {"tcp_packets", qint64(counts.tcpPackets)},
          {"tcp_openings_without_tracking", qint64(counts.untrackedTcpOpenings)},
          {"invalid_scores", qint64(counts.invalidScores)},
          {"skipped", QJsonObject{{"non_ipv4", qint64(counts.skipped[0])},
                                  {"truncated", qint64(counts.skipped[1])},
                                  {"malformed", qint64(counts.skipped[2])},
                                  {"fragment", qint64(counts.skipped[3])}}},
          {"losses", QJsonObject{{"kernel", 0}, {"ring", 0}, {"capture_queue", 0}, {"score_queue", 0}}},
          {"scores", QJsonObject{{"pst", qint64(counts.scores[0])}, {"som", qint64(counts.scores[1])}}},
          {"alerts", QJsonObject{{"pst", qint64(counts.alerts[0])}, {"som", qint64(counts.alerts[1])}}}};
}

int fail(const QString &message) {
  std::cerr << message.toLocal8Bit().constData() << '\n';
  return 1;
}

int evaluate(const evaluation::Input &input, const QString &path, bool bench, bool includePackets,
             bool training) {
  const QFileInfo target(QDir::cleanPath(path));
  if (!target.absoluteDir().mkdir(target.fileName()))
    return fail(QStringLiteral("Cannot create new results directory %1").arg(path));
  const QDir output(target.absoluteFilePath());

  QFile scores(output.filePath("scores.jsonl"));
  QFile packets(output.filePath("packets.jsonl"));
  QJsonObject report{{"format_version", 1},
                     {"feature_version", 1},
                     {"revision", QStringLiteral(KOHMAR_EVAL_REVISION)},
                     {"capture_id", input.captureId},
                     {"mode", bench ? "bench" : "score"},
                     {"packets_exported", includePackets},
                     {"tcp_feedback_files", false},
                     {"automatic_reactions", false}};
  if (training)
    report["training_features"] = true;
  if (!bench) {
    if (const auto executable = fingerprint(QCoreApplication::applicationFilePath()))
      report["evaluator_sha256"] = executable->value("sha256");
  }
  evaluation::Run result;
  evaluation::Output callbacks;
  callbacks.interrupted = [] { return interrupted != 0; };
  callbacks.ready = [&](const capture::PacketReplay::Profile &profile, unsigned link,
                        bool nanos) -> evaluation::OutputResult {
    const auto pcap = fingerprint(input.pcap);
    if (!pcap)
      return std::unexpected(pcap.error());
    QJsonArray profileFiles;
    for (const auto &name : profile.inputs) {
      auto file = fingerprint(name);
      if (!file)
        return std::unexpected(file.error());
      profileFiles.append(*file);
    }
    report["inputs"] = QJsonObject{{"pcap", *pcap}, {"profile", profileFiles}};
    report["link_type"] = qint64(link);
    report["timestamp_precision"] = nanos ? "ns" : "us";
    const auto &settings = profile.settings;
    report["thresholds"] = QJsonObject{{"pst", settings.tcpThreshold}, {"som", settings.flowThreshold}};
    report["parameters"] = QJsonObject{{"tcp_depth", settings.tcpDepth},
                                       {"tcp_feedback_coefficient", settings.training.tcpFeedback},
                                       {"pst_order", profile.pstOrder},
                                       {"pst_score_floor", profile.pstScoreFloor},
                                       {"som_window", settings.flowWindow},
                                       {"som_reference_window", profile.flowReferenceWindow},
                                       {"som_features", profile.flowDimension},
                                       {"som_min_connection_packets", profile.minimumConnectionPackets},
                                       {"som_timeout_ns", "2000000000"},
                                       {"som_iterations", settings.training.somIterations},
                                       {"som_radius", settings.training.somRadius},
                                       {"som_rate", settings.training.somRate},
                                       {"som_seed", SelfOrganizedMap::initializationSeed}};
    if (!bench && !scores.open(QIODevice::WriteOnly | QIODevice::NewOnly))
      return std::unexpected(scores.fileName() + ": " + scores.errorString());
    if (includePackets && !packets.open(QIODevice::WriteOnly | QIODevice::NewOnly))
      return std::unexpected(packets.fileName() + ": " + packets.errorString());
    return {};
  };
  if (!bench)
    callbacks.score = [&](const DetectorScore &score, const evaluation::ScorePosition &position,
                          std::uint64_t id, std::uint64_t origin, bool alert) {
      return writeJson(scores, scoreFields(input.captureId, score, position, id, origin, alert, training));
    };
  if (includePackets)
    callbacks.packet = [&](const capture::ReplayPacket &packet, std::uint64_t origin) {
      return writeJson(packets, packetFields(input.captureId, packet, origin));
    };
  auto completed = evaluation::run(input, callbacks, result);
  for (auto *file : {&scores, &packets}) {
    if (file->isOpen() && !file->flush() && completed)
      completed = std::unexpected(evaluation::Failure{evaluation::FailureStage::Output,
                                                      file->fileName() + ": " + file->errorString()});
  }
  if (interrupted)
    completed = std::unexpected(evaluation::Failure{evaluation::FailureStage::Interrupted, "Interrupted"});
  report["status"] =
      completed
          ? "complete"
          : (completed.error().stage == evaluation::FailureStage::Interrupted ? "interrupted" : "failed");
  if (!completed)
    report["error"] = completed.error().detail;
  report["counts"] = countFields(result.counts);
  report["score_sha256"] = QString::fromLatin1(result.scoreSha256);
  report["first_ns"] = result.firstNs ? QJsonValue(decimal(*result.firstNs)) : QJsonValue();
  report["last_ns"] = result.lastNs ? QJsonValue(decimal(*result.lastNs)) : QJsonValue();
  report["has_observations"] = result.counts.scores[0] || result.counts.scores[1];
  if (bench) {
    const auto seconds = std::chrono::duration<double>(result.wallTime).count();
    report["benchmark"] = QJsonObject{
        {"wall_ns", decimal(result.wallTime.count())},
        {"cpu_seconds", result.cpuSeconds},
        {"records_denominator", qint64(result.counts.records)},
        {"accepted_denominator", qint64(result.counts.accepted)},
        {"peak_rss_kib", qint64(result.peakRssKiB)},
        {"accepted_packets_per_second",
         seconds > 0 ? QJsonValue(result.counts.accepted / seconds) : QJsonValue()},
        {"record_packets_per_second",
         seconds > 0 ? QJsonValue(result.counts.records / seconds) : QJsonValue()},
        {"machine", QSysInfo::currentCpuArchitecture()},
        {"kernel", QSysInfo::kernelVersion()},
        {"host_os", QSysInfo::prettyProductName()},
        {"compiler", QStringLiteral(KOHMAR_EVAL_COMPILER)},
        {"build_configuration", QStringLiteral(KOHMAR_EVAL_CONFIGURATION)},
        {"qt", QString::fromLatin1(qVersion())},
        {"measurement", "offline_read_decode_process_hash"},
    };
  }
  QSaveFile manifest(output.filePath("run.json"));
  if (!manifest.open(QIODevice::WriteOnly))
    return fail(manifest.fileName() + ": " + manifest.errorString());
  if (auto written = writeJson(manifest, report); !written)
    return fail(written.error());
  if (!manifest.commit())
    return fail(manifest.fileName() + ": " + manifest.errorString());
  return completed ? 0 : fail(completed.error().detail);
}
} // namespace

int main(int argc, char **argv) {
  QCoreApplication app(argc, argv);
  QCommandLineParser parser;
  parser.setApplicationDescription(
      "Evaluate ADS detectors on a local classic PCAP using a read-only profile.");
  parser.addHelpOption();
  parser.addPositionalArgument(
      "mode", "score exports JSONL results. bench measures processing. write-profile writes native samples.");
  const QCommandLineOption pcap("pcap", "Read a local PCAP.", "file");
  const QCommandLineOption capture("capture", "Identify this input capture.", "id");
  const QCommandLineOption profile("profile", "Use ads.settings and training samples from this directory.",
                                   "dir");
  const QCommandLineOption output("output", "Create this new directory inside an existing parent.", "dir");
  const QCommandLineOption packets("packets", "Export accepted packet metadata in score mode.");
  const QCommandLineOption training("training-features",
                                    "Include PST states and SOM features for offline training.");
  const QCommandLineOption featureFile("feature-file", "Read a bounded JSON training feature set.", "file");
  parser.addOptions({pcap, capture, profile, output, packets, training, featureFile});
  parser.process(app);
  const auto arguments = parser.positionalArguments();
  if (arguments == QStringList{"write-profile"}) {
    if (parser.value(featureFile).isEmpty() || parser.value(profile).isEmpty() ||
        parser.value(output).isEmpty() || parser.isSet(pcap) || parser.isSet(capture) ||
        parser.isSet(packets) || parser.isSet(training))
      parser.showHelp(2);
    const auto written =
        evaluation::writeProfile(parser.value(featureFile), parser.value(profile), parser.value(output));
    return written ? 0 : fail(written.error());
  }
  if (parser.isSet(featureFile) || arguments.size() != 1 ||
      (arguments[0] != "score" && arguments[0] != "bench") || parser.value(pcap).isEmpty() ||
      parser.value(capture).isEmpty() || parser.value(profile).isEmpty() || parser.value(output).isEmpty() ||
      (arguments[0] == "bench" && (parser.isSet(packets) || parser.isSet(training))))
    parser.showHelp(2);
  std::signal(SIGINT, interrupt);
  std::signal(SIGTERM, interrupt);
  return evaluate({parser.value(pcap), parser.value(profile), parser.value(capture)}, parser.value(output),
                  arguments[0] == "bench", parser.isSet(packets), parser.isSet(training));
}
