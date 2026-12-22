#include "poll.h"
#include "scenario_policy.h"

#include "../ADS/daemon/device_protocol.h"
#include "contract.h"
#include "https.h"
#ifdef KOHMAR_GRPC
#include "grpc.h"
#endif
#ifdef KOHMAR_UDS
#include "local_socket.h"
#endif
#ifdef KOHMAR_MMAP
#include "mapped_link.h"
#endif
#ifdef KOHMAR_MQTT
#include "mqtt.h"
#endif
#ifdef KOHMAR_SSE
#include "sse.h"
#endif
#ifdef KOHMAR_TCP
#include "tcp_tls.h"
#endif
#ifdef KOHMAR_ZMQ
#include "zmq_link.h"
#endif
#ifdef KOHMAR_RABBIT
#include "rabbit.h"
#endif
#ifdef KOHMAR_KAFKA
#include "kafka.h"
#endif
#ifdef KOHMAR_NATS
#include "nats_transport.h"
#endif
#ifdef KOHMAR_QUIC
#include "quic_link.h"
#endif
#include "wire.h"

#include <QCryptographicHash>
#include <QFile>
#include <QJsonDocument>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <stdexcept>
#include <vector>

namespace benchmark {
namespace {
using namespace std::chrono;
using namespace std::chrono_literals;

QByteArray read(const QString &path) {
  QFile in(path);
  if (!in.open(QIODevice::ReadOnly) || in.size() > 4194304)
    throw std::runtime_error("input");
  return in.readAll();
}

void write(const QString &path, const QByteArray &content) {
  QFile out(path);
  if (!out.open(QIODevice::WriteOnly | QIODevice::NewOnly) || out.write(content) != content.size() ||
      !out.flush())
    throw std::runtime_error("output");
}

qint64 ns(Clock::duration duration) { return duration_cast<nanoseconds>(duration).count(); }

bool wait(std::stop_token token, Clock::time_point end) {
  std::mutex lock;
  std::unique_lock guard(lock);
  std::condition_variable_any condition;
  condition.wait_until(guard, token, end, [] { return false; });
  return !token.stop_requested();
}

class Blocks {
public:
  void append(const QJsonObject &row) {
    auto line = canonical(row) + '\n';
    if (bytes.size() + line.size() > 262144)
      flush();
    bytes += line;
    ++count;
  }

  void finish() {
    flush();
    write("index.json", canonical(QJsonObject{{"missing", "0"}, {"blocks", index}}));
  }

private:
  void flush() {
    if (!count)
      return;
    const auto name = QString("block-%1.jsonl").arg(index.size());
    write(name, bytes);
    const auto hash = QCryptographicHash::hash(bytes, QCryptographicHash::Sha256);
    index.append(QJsonObject{{"name", name},
                             {"rows", count},
                             {"bytes", bytes.size()},
                             {"sha256", QString::fromLatin1(hash.toHex())}});
    bytes.clear();
    count = 0;
  }
  int count{};
  QByteArray bytes;
  QJsonArray index;
};

struct Transmission {
  int frame{};
  int batch{};
  qsizetype bytes{};
  qint64 poll{};
  std::optional<qint64> confirmed;
  bool replyAfterDeadline{};
};

struct Submission {
  qint64 due{};
  std::optional<qint64> submitted;
  std::vector<Transmission> sends;
  QJsonObject commandState;
};

struct Settings {
  QJsonObject identity;
  QString attempt;
  int rate{};
  int devices{};
  int count{};
  int repeat{};
  quint64 seed{};
  QString corpus;
  int size{};
  milliseconds interval{};
  seconds warmup{}, duration{}, drain{}, cooldown{};
  QString inputsHash;
  QString scheduleHash;
  QString adapter;
  QJsonObject transport;
  QString scenario;
  QString scenarioFault;
  bool discardFirstCommandResult{};
  bool withCommand{};
};

Settings settings(const QString &attempt) {
  const auto config = QJsonDocument::fromJson(read("plan.json")).object();
  Contract contract(read("schema.json"));
  const auto manifest = contract.read("manifest", canonical(config["manifest"]));
  if (!manifest)
    throw std::runtime_error("manifest");
  const auto repeat = config["repeat"].toInt(-1);
  const auto run = manifest->value("runs").toArray().at(repeat).toObject();
  if (run["attempt_id"].toString() != attempt)
    throw std::runtime_error("attempt");
  const auto request = manifest->value("request").toObject();
  if (request["variants"].toArray().first().toObject()["adapter"] != config["adapter"] ||
      !wire::supports(config["adapter"].toString().toLatin1()))
    throw std::runtime_error("manifest");
  const auto load = request["workload"].toObject();
  if ((request["placement"] == "two_hosts") != QFile::exists("node.ip"))
    throw std::runtime_error("credential");
  const auto times = request["timing"].toObject();
  const auto transport = manifest->value("plan").toObject()["settings"].toObject()["transport"].toObject();
  QJsonObject identity{{"schema_version", 1},
                       {"study_id", manifest->value("study_id")},
                       {"variant_id", run["variant_id"]},
                       {"run_id", run["run_id"]},
                       {"attempt_id", attempt},
                       {"node_id", "cpp"},
                       {"role", "sender"},
                       {"source_id", "1"},
                       {"stream_id", "main"},
                       {"clock_id", "cpp-1-steady"},
                       {"phase", "measure"},
                       {"operation", load["corpus"]},
                       {"direction", load["direction"]},
                       {"duplicate", false},
                       {"out_of_order", false}};
  if (transport["protocol"] == "uds" || transport["protocol"] == "mmap" || transport["protocol"] == "mqtt" ||
      transport["protocol"] == "rabbitmq" || transport["protocol"] == "kafka" ||
      transport["protocol"] == "nats") {
    const auto generation = config["generation"].toInt();
    if (generation < 1 || generation > 999999999)
      throw std::runtime_error("manifest");
    identity.insert("generation", generation);
  }
  return {identity,
          attempt,
          offeredRate(load),
          load["devices"].toArray().first().toInt(),
          run["count"].toString().toInt(),
          repeat,
          load["seed"].toString().toULongLong(),
          load["corpus"].toString(),
          load["payload_bytes"].toArray().first().toInt(),
          milliseconds(transport["poll_ms"].toInt()),
          seconds(times["warmup_s"].toInt()),
          seconds(times["measure_s"].toInt()),
          seconds(times["drain_s"].toInt()),
          seconds(times["cooldown_s"].toInt()),
          run["inputs_sha256"].toString(),
          run["schedule_sha256"].toString(),
          config["adapter"].toString(),
          transport,
          request["scenario"].toObject()["id"].toString(),
          request["fault_profile"].toString("none"),
          transport["protocol"] == "mqtt" && config["test_fault"] == "discard_command_result",
          config["command"].toBool()};
}

class Workload {
public:
  explicit Workload(Settings config, std::atomic<int> &observedDepth)
      : plan(std::move(config)), queueSample(observedDepth), submissions(plan.count) {
    QCryptographicHash hash(QCryptographicHash::Sha256);
    QJsonArray schedule;
    for (int i = 0; i < plan.count; ++i) {
      auto input = generated(i);
      hash.addData(canonical(input) + '\n');
      if (plan.scenario != "S10")
        inputs.emplace_back(std::move(input));
      submissions[i].due = scheduledNs(i, plan.count, plan.rate, plan.scenario, plan.seed, plan.repeat);
      schedule.append(QString::number(submissions[i].due));
    }
    if (QString::fromLatin1(hash.result().toHex()) != plan.inputsHash)
      throw std::runtime_error("input_hash");
    if (QString::fromLatin1(
            QCryptographicHash::hash(canonical(schedule), QCryptographicHash::Sha256).toHex()) !=
        plan.scheduleHash)
      throw std::runtime_error("schedule_hash");
  }

  void produce(std::stop_token token, Clock::time_point origin) {
    for (int i = 0; i < plan.count; ++i) {
      auto &record = submissions[i];
      if (!wait(token, origin + nanoseconds(record.due)))
        return;
      const auto input = inputAt(i);
      std::scoped_lock lock(mutex);
      const auto dropped = queue.droppedCount();
      queue.append(input["corpus"].toString(), {{"benchmark", input}, {"phase", "measure"}});
      if (queue.droppedCount() == dropped) {
        record.submitted = ns(Clock::now() - origin);
        peak = std::max(peak, ++depth);
        queueSample.store(depth, std::memory_order_relaxed);
        available.notify_one();
      }
    }
  }

  int peakDepth() const { return peak; }
  int queueDepth() {
    std::scoped_lock lock(mutex);
    return depth;
  }

  QJsonArray batch(std::stop_token token, Clock::time_point end, bool waitForData) {
    std::unique_lock lock(mutex);
    if (waitForData)
      available.wait_until(lock, token, end, [&] { return depth > 0; });
    auto events = queue.batch();
    if (plan.interval.count() == 0 && !events.isEmpty())
      events = QJsonArray{events.first()};
    for (qsizetype i = 0; i < events.size(); ++i) {
      auto event = events[i].toObject();
      event.insert("send_index", qint64(record(event).sends.size()));
      events[i] = event;
    }
    return events;
  }

  QJsonArray warmupBatch(int &index) const {
    device::Events warmup;
    const int count =
        plan.interval == 0ms
            ? 1
            : int(std::clamp<qint64>((plan.rate * plan.interval.count()) / 1000, 1, device::maxBatch));
    for (int i = 0; i < count; ++i) {
      const auto input = inputAt(index++ % plan.count);
      warmup.append(input["corpus"].toString(),
                    {{"benchmark", input}, {"phase", "warmup"}, {"send_index", 0}});
    }
    return warmup.batch();
  }

  QString dropped() {
    std::scoped_lock lock(mutex);
    return queue.droppedCount();
  }

  void sent(const QJsonArray &batch, int frame, qsizetype bytes, qint64 poll) {
    for (const auto &event : batch)
      record(event.toObject()).sends.push_back({frame, int(batch.size()), bytes, poll, {}});
  }

  void confirm(const QJsonArray &batch, const QString &ack, qint64 received) {
    std::scoped_lock lock(mutex);
    for (const auto &event : batch)
      record(event.toObject()).sends.back().confirmed = received;
    queue.acknowledge(ack);
    depth -= int(batch.size());
    queueSample.store(depth, std::memory_order_relaxed);
  }

  void lateReply(const QJsonArray &batch) {
    for (const auto &event : batch)
      record(event.toObject()).sends.back().replyAfterDeadline = true;
  }

  QJsonObject apply(const QJsonObject &command, Clock::time_point start, Blocks &log, int &effects) {
    const auto received = ns(Clock::now() - start);
    const auto message = command["benchmark"].toObject();
    const int index = message["sequence"].toString().toInt() - 1;
    const auto key = command["command_id"];
    const int send = command["send_index"].toInt(-1);
    if (index < 0 || index >= plan.count || send < 0 || message != inputAt(index) ||
        key != message["correlation_id"] || key != message["body"].toObject()["command_id"])
      throw std::runtime_error("command_type");
    auto row = plan.identity;
    row.insert("role", "receiver");
    row.insert("sequence", message["sequence"]);
    row.insert("correlation_id", key);
    row.insert("send_index", send);
    row.insert("payload_bytes", plan.size);
    if (row.contains("generation"))
      row.insert("payload_sha256", message["content_sha256"]);
    row.insert("received_ns", QString::number(received));
    row.insert("ack_level", "handler");
    auto &record = submissions[index];
    if (!record.submitted && plan.scenario == "S05")
      record.commandState = policy.execute(message["body"].toObject(), plan.seed, plan.repeat);
    const bool rejected =
        (index == 0 && plan.scenarioFault == "command_reject") || record.commandState["status"] == "rejected";
    row.insert("outcome", rejected ? "rejected" : "ok");
    row.insert("content_verified", true);
    auto &effect = record.submitted;
    row.insert("duplicate", effect.has_value());
    if (!effect) {
      effect = received;
      if (!rejected)
        ++effects;
    }
    row.insert("handled_ns", QString::number(ns(Clock::now() - start)));
    log.append(row);
    auto result = record.commandState;
    result.insert("command_id", key);
    result.insert("correlation_id", key);
    result.insert("status", rejected ? "rejected" : "applied");
    result.insert("content_sha256", message["content_sha256"]);
    result.insert("send_index", send);
    return result;
  }

  void publish() const {
    Blocks blocks;
    for (int i = 0; i < plan.count; ++i) {
      const auto &record = submissions[i];
      const auto input = inputAt(i);
      auto base = plan.identity;
      base.insert("sequence", input["sequence"]);
      base.insert("source_id", input["source_id"]);
      base.insert("correlation_id", input["correlation_id"]);
      base.insert("operation", input["corpus"]);
      base.insert("payload_bytes", plan.size);
      if (base.contains("generation"))
        base.insert("payload_sha256", input["content_sha256"]);
      base.insert("scheduled_ns", QString::number(record.due));
      base.insert("deadline_ns", QString::number(ns(plan.duration + plan.drain)));
      base.insert("send_index", 0);
      base.insert("content_verified", false);
      base.insert("ack_level", "none");
      if (record.submitted)
        base.insert("submitted_ns", QString::number(*record.submitted));
      if (record.sends.empty()) {
        base.insert("outcome", record.submitted ? "timeout" : "rejected");
        base.insert("reason_code", record.submitted ? "drain_elapsed" : "overflow");
        blocks.append(base);
        continue;
      }
      int index = 0;
      for (const auto &send : record.sends) {
        auto row = base;
        row.insert("send_index", index++);
        row.insert("encoded_bytes", QString::number(wire::encodedSize(input)));
        row.insert("framed_bytes", QString::number(send.bytes));
        row.insert("batch_id", QString::number(send.frame));
        row.insert("batch_count", send.batch);
        if (send.confirmed) {
          row.insert("outcome", "ok");
          row.insert("content_verified", true);
          row.insert("ack_level", "handler");
          row.insert("ack_received_ns", QString::number(*send.confirmed));
        } else {
          row.insert("outcome", "timeout");
          row.insert("reason_code", send.replyAfterDeadline ? "ack_after_deadline" : "no_ack");
        }
        blocks.append(row);
      }
    }
    blocks.finish();
  }

  qint64 waitMaximum() const {
    qint64 maximum = 0;
    for (const auto &item : submissions)
      if (item.submitted && !item.sends.empty())
        maximum = std::max(maximum, item.sends.front().poll - *item.submitted);
    return maximum;
  }

  const Settings plan;
  ScenarioPolicy policy;

private:
  std::atomic<int> &queueSample;

  QJsonObject generated(int index) const {
    const bool alert =
        (plan.scenario == "S02" && index % 20 == 0) || (plan.scenario == "S06" && index % 4 != 0);
    return message(plan.seed, plan.repeat, index, alert ? QStringLiteral("alert") : plan.corpus, plan.size,
                   plan.scenario, plan.devices);
  }

  QJsonObject inputAt(int index) const { return inputs.empty() ? generated(index) : inputs.at(index); }

  Submission &record(const QJsonObject &event) {
    const auto input = event["benchmark"].toObject();
    const auto index =
        (input["sequence"].toString().toInt() - 1) * plan.devices + input["source_id"].toString().toInt() - 1;
    return submissions.at(index);
  }
  std::vector<Submission> submissions;
  std::vector<QJsonObject> inputs;
  std::mutex mutex;
  std::condition_variable_any available;
  int depth{};
  int peak{};
  device::Events queue;
};

bool matchesReceipts(const QJsonArray &events, const QJsonArray &receipts) {
  if (events.size() != receipts.size())
    return false;
  for (qsizetype i = 0; i < events.size(); ++i) {
    const auto entry = events[i].toObject();
    const auto message = entry["benchmark"].toObject();
    const auto receipt = receipts[i].toObject();
    if (receipt["correlation_id"] != message["correlation_id"] ||
        receipt["content_sha256"] != message["content_sha256"] ||
        receipt["send_index"] != entry["send_index"])
      return false;
  }
  return true;
}

void execute(std::stop_token token, const QString &attempt,
#ifdef KOHMAR_KAFKA
             Kafka &connection,
#else
             quint16 port,
#endif
             std::atomic<quint64> &counts, std::atomic<int> &queueDepth, std::atomic<qint64> &clockOrigin) {
  Workload load(settings(attempt), queueDepth);
  const auto &plan = load.plan;
#ifdef KOHMAR_GRPC
  Grpc connection(port, token);
#elif defined(KOHMAR_MQTT)
  Mqtt connection(port, token, plan.identity, plan.transport["mqtt_qos"].toInt());
#elif defined(KOHMAR_ZMQ)
  ZmqLink connection(port, token);
#elif defined(KOHMAR_RABBIT)
  Rabbit connection(port, token, plan.identity);
#elif defined(KOHMAR_KAFKA)
  connection.setStopToken(token);
#elif defined(KOHMAR_NATS)
  NatsTransport connection(port, token, plan.identity, plan.transport["nats_delivery"] == "jetstream");
#elif defined(KOHMAR_QUIC)
  QuicLink connection(port, token);
#else
  std::optional<Https> connection;
  std::optional<Https> second;
  const bool udsProfile = plan.transport["protocol"] == "uds";
  const bool mmapProfile = plan.transport["protocol"] == "mmap";
  const bool tcpProfile = plan.transport["protocol"] == "tcp";
#ifdef KOHMAR_UDS
  LocalSocket uds(token);
#endif
#ifdef KOHMAR_MMAP
  MappedLink mmap(token, plan.identity["generation"].toInt());
#endif
#ifdef KOHMAR_TCP
  std::optional<TlsFrames> tcp;
  if (tcpProfile)
    tcp.emplace(port, plan.transport, token);
#endif
  if (!udsProfile && !mmapProfile && !tcpProfile) {
    connection.emplace(port, plan.transport, token);
    if (plan.transport["connection"] == "two")
      second.emplace(port, plan.transport, token);
  }
#endif
  const auto start = Clock::now();
  clockOrigin.store(ns(start.time_since_epoch()), std::memory_order_relaxed);
  const auto origin = start + plan.warmup;
  const auto end = origin + plan.duration + plan.drain;
  const bool reverse = plan.identity["direction"] == "java_to_cpp";
  const bool sseRest = plan.transport["notification"] == "sse";
#ifdef KOHMAR_SSE
  std::optional<SseFeed> feed;
  if (sseRest && (reverse || plan.withCommand))
    feed.emplace(port, plan.transport, token, plan.attempt, reverse);
#endif
  Blocks log;
  std::jthread producer;
  if (!reverse)
    producer = std::jthread([&](std::stop_token stop) { load.produce(stop, origin); });
  QFile traces("polls.jsonl");
  if (!traces.open(QIODevice::WriteOnly | QIODevice::NewOnly))
    throw std::runtime_error("poll_trace");
  const auto appendTrace = [&](const QJsonObject &trace) {
    const auto bytes = canonical(trace) + '\n';
    if (traces.write(bytes) != bytes.size())
      throw std::runtime_error("poll_trace");
  };
  QJsonArray results;
  int frameId = 0;
  int skipped = 0;
  int commands = 0;
  int errors = 0;
  bool discardResult = plan.discardFirstCommandResult || plan.scenarioFault == "command_retry";
  quint64 confirmed = 0;
  const bool immediate = plan.interval.count() == 0;
  const bool longPoll = plan.transport.contains("hold_ms");
  const bool stream = immediate && !longPoll && !sseRest;
  auto due = start;
  std::optional<Clock::time_point> regularPoll;
  int warmupIndex = 0;
  const bool warmTelemetry =
      !reverse && plan.count > 0 && plan.warmup > 0s &&
      (plan.adapter == "T01" || plan.adapter == "T02" || plan.adapter == "T03" || plan.adapter == "T04");
  while (due < end && wait(token, due)) {
    auto now = Clock::now();
    // Drain outstanding work only. An idle tick near the deadline cannot be completed reliably.
    if (now >= end ||
        (longPoll && reverse && results.isEmpty() && end - now <= milliseconds(longPollReplyReserveMs)) ||
        (now >= origin + plan.duration && confirmed == quint64(plan.count) && results.isEmpty()))
      break;
    const bool notificationOnly = sseRest && reverse && results.isEmpty();
#ifdef KOHMAR_SSE
    HttpResult notification;
    if (feed && (notificationOnly || (!reverse && commands == 0))) {
      notification = feed->receive(std::min(end, now + (reverse ? 1200ms : 80ms)));
      if (!notification.trace.isEmpty()) {
        notification.trace.insert("channel", "sse");
        notification.trace.insert("finished_ns", QString::number(ns(Clock::now() - start)));
        appendTrace(notification.trace);
      }
      if (notificationOnly && !notification.reply) {
        due = Clock::now() + (notification.trace.isEmpty() ? 0ms : 30ms);
        continue;
      }
    }
#endif
#ifdef KOHMAR_QUIC
    const bool commandLane =
        reverse || !results.isEmpty() || (plan.withCommand && commands == 0 && frameId % 4 == 2);
    const bool noTelemetry = frameId < 2 || commandLane;
#else
    const bool noTelemetry = frameId == 0;
#endif
    const bool warmupFrame = warmTelemetry && !noTelemetry && now < origin;
    const bool waiting = !warmupFrame && stream && !noTelemetry && !reverse && results.isEmpty();
    const auto events = noTelemetry   ? QJsonArray{}
                        : warmupFrame ? load.warmupBatch(warmupIndex)
                                      : load.batch(token, end, waiting);
    if (waiting) {
      now = Clock::now();
      if (events.isEmpty() || token.stop_requested() || now >= end)
        break;
    }
    const auto expected =
        events.isEmpty() ? QStringLiteral("0") : events.last().toObject()["sequence"].toString();
    auto frame = device::exchange("lab", plan.attempt,
                                  {{"dropped_events", load.dropped()}, {"command_journal_available", true}},
                                  events, {"telemetry", "commands"}, results);
    if (!notificationOnly)
      ++frameId;
    frame.insert("snapshot_sequence", QString::number(frameId));
    const auto encoded = wire::encode(frame);
    if (encoded.size() > device::maxBodyBytes)
      throw std::runtime_error("body_limit");
    const auto body =
        plan.transport["compression"] == "deflate_request" ? qCompress(encoded).sliced(4) : encoded;
    if (body.size() > device::maxBodyBytes)
      throw std::runtime_error("body_limit");
    const auto sent = Clock::now();
#ifdef KOHMAR_GRPC
    if (sent >= end)
      break;
    const bool last = plan.count > 0 && plan.scenario != "S06" &&
                      confirmed + quint64(reverse ? results.size() : events.size()) == quint64(plan.count);
    auto response = connection.post(body, end, last);
    response.trace.insert("confirmed_before", QString::number(confirmed));
    if (reverse && !results.isEmpty())
      response.trace.insert("pending_id", results.first().toObject()["command_id"]);
    else if (!events.isEmpty())
      response.trace.insert("pending_id",
                            events.first().toObject()["benchmark"].toObject()["correlation_id"]);
#elif defined(KOHMAR_KAFKA)
    if (sent >= end)
      break;
    const bool bootstrap = frameId == 1 && !reverse && now < origin;
    auto response = connection.post(body, end, frameId, bootstrap);
#elif defined(KOHMAR_MQTT) || defined(KOHMAR_ZMQ) || defined(KOHMAR_RABBIT) || defined(KOHMAR_NATS)
    auto response = connection.post(body, end, frameId);
#elif defined(KOHMAR_QUIC)
    auto response = connection.post(body, end, commandLane);
#else
    const auto post = [&] {
#ifdef KOHMAR_TCP
      if (tcp)
        return tcp->post(body, end);
#endif
#ifdef KOHMAR_UDS
      if (udsProfile)
        return uds.post(body, end);
#endif
#ifdef KOHMAR_MMAP
      if (mmapProfile)
        return mmap.post(body, end);
#endif
      return (second && frameId % 2 == 0 ? *second : *connection).post(body, end);
    };
#ifdef KOHMAR_SSE
    const auto pushedCommands =
        !reverse && notification.reply ? (*notification.reply)["commands"].toArray() : QJsonArray{};
    auto response = notificationOnly ? std::move(notification) : post();
#else
    auto response = post();
#endif
#endif
    auto &trace = response.trace;
    bool waitingForResult = false;
    const bool submitted = !plan.identity.contains("generation") || trace["published"].toBool();
    if (submitted && !warmupFrame)
      load.sent(events, frameId, body.size(), ns(sent - origin));
    if (plan.identity.contains("generation")) {
      trace.insert("generation", plan.identity["generation"]);
      trace.insert("attempt_id", plan.attempt);
      if (!events.isEmpty()) {
        const auto item = events.first().toObject();
        const auto content = item["benchmark"].toObject();
        trace.insert("event_id", content["correlation_id"]);
        trace.insert("event_send_index", item["send_index"]);
        trace.insert("event_sha256", content["content_sha256"]);
      }
    }
    trace.insert("uncompressed_bytes", QString::number(encoded.size()));
    trace.insert("snapshot", QString::number(frameId));
    trace.insert("events", events.size());
    trace.insert("results", results.size());
    if (!results.isEmpty())
      trace.insert("result_id", results.first().toObject()["command_id"]);
    trace.insert("poll_ns", QString::number(ns(now - start)));
    trace.insert("sent_ns", QString::number(ns(sent - start)));
    trace.insert("finished_ns", QString::number(ns(Clock::now() - start)));
    trace.insert("encode_ns", QString::number(ns(sent - now)));
    trace.insert("phase", now < origin ? "warmup" : now < origin + plan.duration ? "measure" : "drain");
    if (plan.scenario == "S03" || plan.scenario == "S06")
      trace.insert("queue_depth_before", load.queueDepth());
    const auto &reply = response.reply;
    const bool verified =
        submitted && reply && (*reply)["version"].toInt() == device::protocolVersion &&
        (*reply)["boot_id"].toString() == plan.attempt && (*reply)["ack_sequence"].toString() == expected &&
        matchesReceipts(events, (*reply)["receipts"].toArray()) && (*reply)["commands"].isArray() &&
        (*reply)["commands"].toArray().size() <= 1 &&
        (!sseRest || notificationOnly ||
         ((*reply)["commands"].toArray().isEmpty() && (*reply)["result_ack"].toArray() == results));
    const auto verifiedAt = Clock::now();
#ifdef KOHMAR_KAFKA
    const bool late = verifiedAt > end;
#else
    const bool late = plan.transport["protocol"] == "grpc" && verifiedAt > end;
#endif
    const bool acknowledged = verified && !late;
    if (verified && late) {
      trace.insert("late_ack_ns", QString::number(ns(verifiedAt - start)));
      if (!warmupFrame)
        load.lateReply(events);
    }
    trace.insert("acknowledged", acknowledged);
    if (acknowledged) {
      if (!warmupFrame) {
        load.confirm(events, expected, ns(verifiedAt - origin));
        confirmed += events.size();
      }
      if (plan.scenario == "S08" && !events.isEmpty())
        trace.insert("handler_ack_ns", QString::number(ns(verifiedAt - start)));
      trace.insert("ack_ns", QString::number(ns(Clock::now() - sent)));
      if ((*reply)["result_ack"].toArray() == results) {
        if (reverse)
          confirmed += results.size();
        results = {};
      }
      auto incoming = (*reply)["commands"].toArray();
#ifdef KOHMAR_SSE
      if (!pushedCommands.isEmpty())
        incoming = pushedCommands;
#endif
      for (const auto &item : incoming) {
        auto command = item.toObject();
        if (command["device_id"] != "lab" || command["type"] != "policy_sync")
          throw std::runtime_error("command_type");
        if (reverse) {
          if (!results.isEmpty())
            throw std::runtime_error("command_type");
          trace.insert("command_id", command["command_id"]);
          if (plan.scenarioFault == "command_timeout" && command["benchmark"].toObject()["sequence"] == "1") {
            waitingForResult = true;
#ifdef KOHMAR_SSE
            if (feed)
              feed->reconnect();
#endif
            continue;
          }
          results.append(load.apply(command, start, log, commands));
          if (discardResult) {
            results = {};
            discardResult = false;
            trace.insert("discarded_command_result", true);
#ifdef KOHMAR_SSE
            if (feed)
              feed->reconnect();
#endif
          }
        } else if (results.isEmpty()) {
          const auto control = message(42, 0, 0, "command", 256);
          if (command["benchmark"] != control || command["send_index"].toInt(-1) != 0 ||
              command["command_id"] != "235cd369-ec49-4ec6-90df-067bcc63d392")
            throw std::runtime_error("command_type");
          if (!commands)
            ++commands;
          results.append(QJsonObject{{"command_id", command["command_id"]},
                                     {"status", "applied"},
                                     {"correlation_id", control["correlation_id"]},
                                     {"content_sha256", control["content_sha256"]},
                                     {"send_index", 0}});
        }
      }
    } else if (!verified) {
      ++errors;
#ifdef KOHMAR_SSE
      if (!pushedCommands.isEmpty())
        feed->reconnect();
#endif
    }
    if (plan.scenario == "S03" || plan.scenario == "S06")
      trace.insert("queue_depth", load.queueDepth());
    // One snapshot per exchange. Both values are bounded by the manifest's message limit.
    counts.store((confirmed << 32) | load.dropped().toUInt(), std::memory_order_relaxed);
    if (!notificationOnly)
      appendTrace(trace);
    if (immediate) {
      if (plan.transport["protocol"] == "mmap" && !acknowledged)
        break;
      if (plan.count > 0 && confirmed == quint64(plan.count) && results.isEmpty())
        break;
      due = Clock::now() + (acknowledged && !waitingForResult ? milliseconds(0) : milliseconds(100));
      if (warmupFrame)
        due = std::max(due, std::min(origin, now + nanoseconds(1'000'000'000LL / plan.rate)));
      continue;
    }
    if (regularPoll) {
      due = *regularPoll;
      regularPoll.reset();
    } else {
      due += plan.interval;
      // Keep the transport's measured polling cadence when a short warmup has only its cold poll.
      if (warmTelemetry && frameId == 1 && due >= origin && Clock::now() < origin) {
        regularPoll = due;
        due = std::max(Clock::now(), start + duration_cast<milliseconds>(plan.warmup) / 2);
        continue;
      }
    }
    while (due < Clock::now() && due < end) {
      ++skipped;
      due += plan.interval;
    }
  }
  const auto closeStream = [&] {
#ifdef KOHMAR_TCP
    if (tcp)
      return tcp->closeStream();
#endif
#ifdef KOHMAR_UDS
    if (udsProfile)
      return uds.closeStream();
#endif
#ifdef KOHMAR_MMAP
    if (mmapProfile)
      return mmap.closeStream();
#endif
#if defined(KOHMAR_GRPC) || defined(KOHMAR_MQTT) || defined(KOHMAR_ZMQ) || defined(KOHMAR_QUIC) ||           \
    defined(KOHMAR_RABBIT) || defined(KOHMAR_KAFKA) || defined(KOHMAR_NATS)
    return connection.closeStream();
#else
    return connection->closeStream();
#endif
  };
  const bool closed = stream && closeStream();
  if (!wait(token, end + plan.cooldown))
    return;
  if (reverse)
    log.finish();
  else {
    producer.join();
    load.publish();
  }
  if (!traces.flush())
    throw std::runtime_error("poll_trace");
  traces.close();
  write("sender.json", canonical(QJsonObject{{"inputs_sha256", plan.inputsHash},
                                             {"skipped_ticks", skipped},
                                             {"queue_peak", load.peakDepth()},
                                             {"http_errors", errors},
                                             {"stream_closed", closed},
                                             {"commands", commands},
                                             {"dropped", load.dropped()},
                                             {"wait_max_ns", QString::number(load.waitMaximum())}}));
}
} // namespace

Poll::Poll(QString attempt, bool local) : attempt(std::move(attempt)), local(local) {}

QByteArray Poll::apply(const QByteArray &command, const QByteArray &parameter) {
  if (command == "link" && !linked) {
    const auto parts = parameter.split(':');
    if (parts.size() != 2)
      return "reject";
    bool valid = false;
    port = parts.first().toUShort(&valid);
    linked = valid && (local ? port == 0 : port > 0);
#ifdef KOHMAR_KAFKA
    if (linked) {
      try {
        kafka = std::make_unique<Kafka>(port, std::stop_token{}, settings(attempt).identity);
      } catch (const std::exception &) {
        linked = false;
      }
    }
#endif
    return linked ? "ready" : "reject";
  }
  if (command == "start" && linked && progress == Progress::Idle) {
    progress = Progress::Running;
    worker = std::jthread([this](std::stop_token token) {
      try {
#ifdef KOHMAR_KAFKA
        execute(token, attempt, *kafka, counts, queueDepth, clockOrigin);
#else
        execute(token, attempt, port, counts, queueDepth, clockOrigin);
#endif
        progress = token.stop_requested() ? Progress::Failed : Progress::Complete;
      } catch (const std::bad_alloc &) {
        fault = "allocation";
        progress = Progress::Failed;
      } catch (const std::runtime_error &error) {
        const QByteArray reason(error.what());
        for (const auto *name : {"input", "output", "manifest", "attempt", "input_hash", "credential",
                                 "command_type", "body_limit", "schedule_hash"})
          if (reason == name)
            fault = name;
        progress = Progress::Failed;
      } catch (const std::exception &) {
        progress = Progress::Failed;
      }
    });
    return "running";
  }
  if (command == "drop" && progress == Progress::Running) {
    worker.request_stop();
    return "disconnected";
  }
  if (command == "progress") {
    const auto sample = counts.load(std::memory_order_relaxed);
    return QByteArray::number(sample >> 32) + ' ' + QByteArray::number(static_cast<quint32>(sample));
  }
  if (command == "queue")
    return QByteArray::number(queueDepth.load(std::memory_order_relaxed));
  if (command == "origin")
    return QByteArray::number(clockOrigin.load(std::memory_order_relaxed));
  if (command == "status") {
    switch (progress.load()) {
    case Progress::Idle:
      return "ready";
    case Progress::Running:
      return "running";
    case Progress::Complete:
      return "complete";
    case Progress::Failed:
      return "failed_" + fault;
    }
  }
  if (command == "drain" && progress == Progress::Complete)
    return "drained";
  if (command == "report" && progress == Progress::Complete)
    return "written";
  if (command == "stop") {
    worker.request_stop();
    return "stopped";
  }
  return "reject";
}
} // namespace benchmark
