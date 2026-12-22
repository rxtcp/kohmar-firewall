#include "contract.h"
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QSet>
#include <cmath>

namespace benchmark {
QByteArray canonical(const QJsonValue &value) {
  if (value.isObject()) {
    const auto object = value.toObject();
    QByteArrayList parts;
    for (auto it = object.begin(); it != object.end(); ++it)
      parts.append(canonical(it.key()) + ':' + canonical(it.value()));
    return '{' + parts.join(',') + '}';
  }
  if (value.isArray()) {
    QByteArrayList parts;
    const auto array = value.toArray();
    for (const auto &item : array)
      parts.append(canonical(item));
    return '[' + parts.join(',') + ']';
  }
  auto wrapped = QJsonDocument(QJsonArray{value}).toJson(QJsonDocument::Compact);
  return wrapped.mid(1, wrapped.size() - 2);
}

QString digest(const QJsonValue &value) {
  return QString::fromLatin1(QCryptographicHash::hash(canonical(value), QCryptographicHash::Sha256).toHex());
}

namespace {
QString pointer(QString key) { return key.replace("~", "~0").replace("/", "~1"); }

QByteArray preserveTextBom(const QByteArray &data) {
  constexpr QByteArrayView bom("\xef\xbb\xbf", 3);
  if (!data.contains(bom))
    return data;
  // Qt can strip a leading U+FEFF while converting a JSON string from UTF-8.
  // Escaping that code point inside strings preserves it in the parsed value.
  QByteArray result;
  result.reserve(data.size());
  bool quoted = false;
  for (qsizetype at = 0; at < data.size();) {
    const char current = data[at];
    if (quoted && current == '\\' && at + 1 < data.size()) {
      result.append(data.constData() + at, 2);
      at += 2;
    } else if (quoted && QByteArrayView(data).sliced(at).startsWith(bom)) {
      result.append("\\ufeff");
      at += bom.size();
    } else {
      if (current == '"')
        quoted = !quoted;
      result.append(current);
      ++at;
    }
  }
  return result;
}

// Qt collapses duplicate keys. Walk the syntactically checked tokens before using the DOM.
class Keys {
public:
  explicit Keys(QByteArrayView input) : bytes(input) {}
  QString scan(const QString &path = {}, int depth = 0) {
    if (depth > 32)
      return "syntax /";
    whitespace();
    const auto c = peek();
    if (c == '"') {
      string();
      return {};
    }
    if (c != '[' && c != '{') {
      const auto begin = pos;
      while (pos < bytes.size() && !QByteArrayView(" \t\r\n,]}").contains(peek()))
        ++pos;
      const auto token = bytes.sliced(begin, pos - begin);
      if ((c == '-' || (c >= '0' && c <= '9')) &&
          (token.contains('.') || token.contains('e') || token.contains('E')))
        return "range " + path;
      return {};
    }
    ++pos;
    QSet<QString> seen;
    whitespace();
    int index = 0;
    while (pos < bytes.size() && peek() != ']' && peek() != '}') {
      QString child = path + '/';
      if (c == '{') {
        const auto start = pos;
        string();
        auto key = QJsonDocument::fromJson('[' + bytes.sliced(start, pos - start).toByteArray() + ']')
                       .array()
                       .first()
                       .toString();
        child += pointer(key);
        if (seen.contains(key))
          return "duplicate " + child;
        seen.insert(key);
        whitespace();
        ++pos;
      } else {
        child += QString::number(index++);
      }
      if (auto failure = scan(child, depth + 1); !failure.isEmpty())
        return failure;
      whitespace();
      if (peek() == ',') {
        ++pos;
        whitespace();
      }
    }
    ++pos;
    return {};
  }

private:
  char peek() const { return pos < bytes.size() ? bytes[pos] : '\0'; }
  void whitespace() {
    while (pos < bytes.size() && QByteArrayView(" \t\r\n").contains(peek()))
      ++pos;
  }
  void string() {
    ++pos;
    while (pos < bytes.size()) {
      char c = bytes[pos++];
      if (c == '"')
        break;
      if (c == '\\' && pos < bytes.size())
        ++pos;
    }
  }
  QByteArrayView bytes;
  qsizetype pos = 0;
};

QString scalar(const QString &type, const QJsonValue &value, const QString &path) {
  const auto text = value.toString();
  static const QMap<QString, QRegularExpression> patterns{
      {"hash", QRegularExpression("\\A[0-9a-f]{64}\\z")},
      {"id", QRegularExpression("\\A[a-zA-Z0-9_-]{1,128}\\z")},
      {"uuid7",
       QRegularExpression("\\A[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\\z")},
      {"u64", QRegularExpression("\\A(?:0|[1-9][0-9]{0,19})\\z")},
      {"hex", QRegularExpression("\\A[0-9a-f]*\\z")},
      {"pad", QRegularExpression("\\Ax*\\z")},
      {"text", QRegularExpression("\\A[^\\x00-\\x1f]{1,256}\\z")}};
  bool valid = false;
  if (type == "bool")
    valid = value.isBool();
  else if (patterns.contains(type)) {
    valid = value.isString() && text.isValidUtf16() && patterns.value(type).match(text).hasMatch();
    if (valid && type == "u64")
      text.toULongLong(&valid);
    if (type == "hex")
      valid = valid && text.size() <= 131072 && text.size() % 2 == 0;
    if (type == "pad")
      valid = valid && text.size() <= 65536;
  } else {
    return value.isString() && type.split('|').contains(text) ? QString{} : "choice " + path;
  }
  return valid ? QString{} : type + " " + path;
}

const char *nativeProtocol(const QJsonValue &adapter) {
  if (adapter == "T08")
    return "jni";
  if (adapter == "T09")
    return "ffm";
  if (adapter == "T11")
    return "jna";
  return nullptr;
}

QString validatePlan(const QJsonObject &plan, const QString &path) {
  const auto params = plan["parameters"].toObject();
  const auto prefix = path + "/parameters/";
  for (auto key : {"fault_profile", "resource_profile"})
    if (!params.contains(key))
      return "required " + prefix + key;
  if (params["resource_profile"] != plan["settings"].toObject()["resource_profile"])
    return "combination " + path + "/settings/resource_profile";
  const auto load = params["workload"].toObject();
  const auto limits = plan["settings"].toObject()["quotas"].toObject();
  const auto timing = params["timing"].toObject();
  const auto scenario = params["scenario"].toObject()["id"].toString();
  const auto devices = load["devices"].toArray();
  if (params["variants"].toArray().size() != 1 || devices.size() != 1 ||
      (scenario != "S09" && devices != QJsonArray{1}) || load["rate_per_second"].toArray().size() != 1 ||
      load["payload_bytes"].toArray().size() != 1)
    return "combination " + prefix + "workload";
  const auto transport = plan["settings"].toObject()["transport"].toObject();
  const auto interval = transport["poll_ms"].toInt();
  const auto profile = params["variants"].toArray().first().toObject()["profile"].toString();
  const auto adapter = params["variants"].toArray().first().toObject().value("adapter");
  const auto nativeBinding = nativeProtocol(adapter);
  const bool native = nativeBinding != nullptr;
  const bool mqtt = adapter == "T10";
  const bool mmap = adapter == "T07";
  const bool local = mmap || adapter == "T06" || adapter == "T12";
  const bool unary = adapter == "T17";
  const bool cold = unary && profile == "unary-cold";
  const bool grpc = adapter == "T05" || adapter == "T13" || unary;
  const bool tcp = adapter == "T16";
  const bool curve = adapter == "T18";
  const bool quic = adapter == "T19";
  const bool rabbit = adapter == "T20";
  const bool kafka = adapter == "T21";
  const bool nats = adapter == "T22";
  const bool tls13 = quic || rabbit || kafka || nats;
  const bool stream = mqtt || local || grpc || tcp || curve || tls13 || adapter == "T03" || adapter == "T04";
  const bool longPoll = adapter == "T14";
  const bool sseRest = adapter == "T15";
  const bool waitingForCommand = (longPoll || sseRest) && load["direction"] == "java_to_cpp";
  const auto protocol = mqtt     ? "mqtt"
                        : mmap   ? "mmap"
                        : local  ? "uds"
                        : grpc   ? "grpc"
                        : tcp    ? "tcp"
                        : curve  ? "zmq"
                        : quic   ? "quic"
                        : rabbit ? "rabbitmq"
                        : kafka  ? "kafka"
                        : nats   ? "nats"
                        : stream ? "wss"
                                 : "https";
  if (transport.contains("native_abi") != native || transport["ack"] != (native ? "local" : "handler") ||
      transport["client"] != (native ? "java" : "cpp"))
    return "combination " + path + "/settings/transport";
  if ((transport["connection"] == "cold") != cold || transport.contains("mqtt_qos") != mqtt ||
      transport.contains("hold_ms") != longPoll || transport.contains("notification") != sseRest ||
      (mqtt && profile != "mqtt-qos" + QString::number(transport["mqtt_qos"].toInt())) ||
      transport.contains("nats_delivery") != nats ||
      (nats && profile != QStringLiteral("nats-") + transport["nats_delivery"].toString()) ||
      transport.contains("ring_abi") != mmap || transport.contains("slot_capacity") != mmap ||
      transport.contains("certificate_profile") == (local || native || curve) ||
      transport.contains("key_profile") != curve ||
      (native  ? transport["security"] != "agent_process"
       : local ? transport["security"] != "same_uid"
       : curve ? transport["security"] != "curve"
       : tls13 ? transport["security"] != "mtls13"
               : (transport["security"] != "mtls" && transport["security"] != "mtls12")))
    return "combination " + path + "/settings/transport";
  if (native) {
    if (transport["protocol"] != nativeBinding || transport["method"] != "call" || interval != 0 ||
        transport["batch_limit"].toInt() != 4 || transport["initial_poll"] != "none" ||
        transport["missed_tick"] != "none" || transport["compression"] != "off" ||
        transport["connection"] != "reuse")
      return "combination " + path + "/settings/transport";
  } else if (stream) {
    if (transport["protocol"] != protocol || transport["method"] != (unary ? "unary" : "stream") ||
        interval != 0 || transport["batch_limit"].toInt() != 1 || transport["initial_poll"] != "none" ||
        transport["missed_tick"] != "none" ||
        transport["security"] != (local   ? "same_uid"
                                  : curve ? "curve"
                                  : tls13 ? "mtls13"
                                          : "mtls") ||
        transport["compression"] != "off" || transport["connection"] != (cold ? "cold" : "reuse"))
      return "combination " + path + "/settings/transport";
  } else if (transport["protocol"] != "https" || transport["method"] != "POST" ||
             transport["batch_limit"].toInt() != 64 || transport["initial_poll"] != "immediate" ||
             transport["missed_tick"] != (waitingForCommand ? "none" : "skip"))
    return "combination " + path + "/settings/transport";
  if ((longPoll || sseRest) && interval != (waitingForCommand ? 0 : 500))
    return "combination " + path + "/settings/transport/poll_ms";
  if (!native && !stream && !longPoll && !sseRest && interval != 2000 &&
      (profile != "controlled" || (interval != 100 && interval != 500)))
    return "combination " + path + "/settings/transport/poll_ms";
  if ((profile == "poll-v1" || longPoll || sseRest) &&
      (transport["security"] != "mtls" || transport["connection"] != "reuse" ||
       transport["compression"] != "off"))
    return "combination " + path + "/settings/transport";
  const auto rate = qint64(offeredRate(load));
  const auto size = load["payload_bytes"].toArray().first().toInteger();
  const auto repeats = params["repetitions"].toInteger();
  const auto total = rate * timing["measure_s"].toInteger() * repeats;
  if (scenario == "S05" && rate * timing["measure_s"].toInteger() > 512)
    return "capacity " + prefix + "workload";
  if (scenario == "S06" && rate * timing["measure_s"].toInteger() < 4)
    return "capacity " + prefix + "workload";
  if (scenario == "S09" &&
      (rate > 10000 || rate * timing["measure_s"].toInteger() < devices.first().toInteger()))
    return "capacity " + prefix + "workload";
  const auto duration = timing["warmup_s"].toInt() + timing["measure_s"].toInt() + timing["drain_s"].toInt() +
                        timing["cooldown_s"].toInt();
  // At best the first poll carries command 1, and poll N + 1 carries its final result.
  const auto available = 1000LL * (timing["measure_s"].toInteger() + timing["drain_s"].toInteger());
  if (load["direction"] == "java_to_cpp" && rate * timing["measure_s"].toInteger() * interval >= available)
    return "capacity " + prefix + "timing";
  const auto durationProfile = params["scenario"].toObject()["duration_profile"];
  const bool endurance = scenario == "S10" && (durationProfile == "24h" || durationProfile == "72h");
  const auto deadline = limits["deadline_s"].toInt();
  if (duration > deadline || (!endurance && (deadline > 600 || limits["disk_mib"].toInt() > 1024)))
    return "capacity " + prefix + "timing";
  if (repeats > limits["max_runs"].toInt() || total > limits["max_messages"].toInt() ||
      total * (size * 2 + 512) > (limits["disk_mib"].toInteger() << 20))
    return "capacity " + prefix + "repetitions";
  return {};
}

QJsonObject normalizedRequest(QJsonObject request) {
  if (!request.contains("fault_profile"))
    request.insert("fault_profile", "none");
  if (!request.contains("resource_profile"))
    request.insert("resource_profile", "smoke");
  return request;
}

QString validateManifest(const QJsonObject &doc, const QString &path) {
  const auto plan = doc["plan"].toObject();
  const auto params = plan["parameters"].toObject();
  const auto request = normalizedRequest(doc["request"].toObject());
  if (request != params)
    return "mismatch " + path + "/request";
  if (doc["relation"] != "root" && !doc.contains("parent_study_id"))
    return "required " + path + "/parent_study_id";
  if ((doc["relation"] == "root" && doc.contains("parent_study_id")) ||
      doc["parent_study_id"] == doc["study_id"])
    return "combination " + path + "/parent_study_id";
  if (digest(plan) != doc["plan_sha256"].toString())
    return "checksum " + path + "/plan_sha256";
  const auto runs = doc["runs"].toArray();
  if (runs.size() != params["repetitions"].toInt())
    return "length " + path + "/runs";
  auto variant = plan;
  auto factors = params;
  factors.remove("repetitions");
  variant.insert("parameters", factors);
  const auto id = digest(variant);
  const auto count =
      params["timing"].toObject()["measure_s"].toInteger() * offeredRate(params["workload"].toObject());
  QSet<QString> seen;
  QJsonArray inputs, schedules;
  for (int i = 0; i < runs.size(); ++i) {
    const auto run = runs.at(i).toObject();
    const auto prefix = path + "/runs/" + QString::number(i) + "/";
    for (auto key : {"run_id", "attempt_id"}) {
      const auto uid = run[key].toString();
      if (seen.contains(uid))
        return "duplicate " + prefix + key;
      seen.insert(uid);
    }
    if (run["repeat_index"].toInt() != i)
      return "mismatch " + prefix + "repeat_index";
    if (run["variant_id"].toString() != id)
      return "checksum " + prefix + "variant_id";
    if (run["count"].toString() != QString::number(count))
      return "mismatch " + prefix + "count";
    inputs.append(run["inputs_sha256"]);
    schedules.append(run["schedule_sha256"]);
  }
  if (digest(inputs) != doc["inputs_sha256"].toString())
    return "checksum " + path + "/inputs_sha256";
  if (digest(schedules) != doc["schedule_sha256"].toString())
    return "checksum " + path + "/schedule_sha256";
  return {};
}

QString semantic(const QJsonObject &object, const QString &path) {
  if (object.contains("runs"))
    return validateManifest(object, path);
  if (object.contains("parameters"))
    return validatePlan(object, path);
  if (object.contains("adapter")) {
    const auto adapter = object.value("adapter");
    const bool native = nativeProtocol(adapter) != nullptr;
    const bool binary = adapter == "T02" || adapter == "T04" || adapter == "T05" || adapter == "T06" ||
                        adapter == "T07" || adapter == "T10" || adapter == "T13" || adapter == "T16" ||
                        adapter == "T17" || adapter == "T18" || adapter == "T19" || adapter == "T20" ||
                        adapter == "T21" || adapter == "T22";
    if (object["codec"] != (native ? "bytes" : binary ? "protobuf" : "json"))
      return "choice " + path + "/codec";
    const auto profile = object.value("profile").toString();
    const bool local = adapter == "T06" || adapter == "T07" || adapter == "T12" || adapter == "T13" || native;
    const bool supported = adapter == "T10"   ? profile.startsWith("mqtt-qos")
                           : adapter == "T14" ? profile == "long-poll"
                           : adapter == "T15" ? profile == "sse-rest"
                           : adapter == "T17" ? profile == "unary-reuse" || profile == "unary-cold"
                           : adapter == "T20" ? profile == "rabbit-durable"
                           : adapter == "T21" ? profile == "kafka-ordered"
                           : adapter == "T22" ? (profile == "nats-core" || profile == "nats-jetstream")
                           : local            ? profile == "local"
                                   : profile == "controlled" || (adapter == "T01" && profile == "poll-v1");
    if (!supported)
      return "choice " + path + "/profile";
  }
  if (object.contains("variants")) {
    const auto workload = object["workload"].toObject();
    const auto scenario = object["scenario"].toObject()["id"].toString();
    const auto fault = object["fault_profile"].toString("none");
    const bool network = scenario == "S08";
    const bool scale = scenario == "S09";
    const bool endurance = scenario == "S10";
    const auto durationProfile = object["scenario"].toObject()["duration_profile"].toString();
    if (endurance != !durationProfile.isEmpty())
      return "combination " + path + "/scenario/duration_profile";
    if ((durationProfile == "24h" || durationProfile == "72h") &&
        (object["resource_profile"] != "research" ||
         object["timing"].toObject()["measure_s"].toInt() != (durationProfile == "24h" ? 86400 : 259200)))
      return "combination " + path + "/timing";
    if (scale != workload.contains("rate_basis"))
      return "combination " + path + "/workload/rate_basis";
    if (scale) {
      const QJsonArray supported{1, 10, 100, 1000};
      for (const auto &device : workload["devices"].toArray())
        if (!supported.contains(device))
          return "choice " + path + "/workload/devices";
    }
    if ((fault.startsWith("stop_") && scenario != "S07") ||
        (fault.startsWith("command_") && scenario != "S04") ||
        (scenario == "S07" && !fault.startsWith("stop_")) || network != fault.startsWith("network_"))
      return "combination " + path + "/fault_profile";
    const bool idle = scenario == "S01";
    if ((idle || scenario == "S07" || network || scale || endurance) && object["placement"] != "same_host")
      return "combination " + path + "/placement";
    if (network && object["timing"].toObject()["measure_s"].toInt() < 5)
      return "capacity " + path + "/timing";
    if (idle && workload["rate_per_second"].toArray() != QJsonArray{0})
      return "combination " + path + "/workload/rate_per_second";
    if (idle && (workload["corpus"] != "empty" || workload["direction"] != "cpp_to_java"))
      return "combination " + path + "/workload";
    if ((scenario == "S02" || scenario == "S06") &&
        (workload["corpus"] != "snapshot" || workload["direction"] != "cpp_to_java"))
      return "combination " + path + "/workload/corpus";
    if ((scenario == "S03" || scenario == "S07" || network || scale || endurance) &&
        (workload["corpus"] != "alert" || workload["direction"] != "cpp_to_java"))
      return "combination " + path + "/workload/corpus";
    if ((scenario == "S04" || scenario == "S05") &&
        (workload["corpus"] != "command" || workload["direction"] != "java_to_cpp"))
      return "combination " + path + "/workload/corpus";
    if (workload["direction"] == "java_to_cpp" && workload["corpus"] != "command")
      return "choice " + path + "/workload/direction";
    const auto variants = object["variants"].toArray();
    for (const auto &variant : variants) {
      const auto adapter = variant.toObject().value("adapter");
      const bool native = nativeProtocol(adapter) != nullptr;
      if (fault.startsWith("stop_broker_") && adapter != "T10" && adapter != "T20" && adapter != "T21" &&
          adapter != "T22")
        return "combination " + path + "/fault_profile";
      if (network && (adapter == "T06" || adapter == "T07" || adapter == "T12" || adapter == "T13" || native))
        return "combination " + path + "/variants";
      if ((object["placement"] == "in_process") != native)
        return "combination " + path + "/placement";
      if ((workload["direction"] == "java_native") != native || (native && workload["corpus"] != "bytes"))
        return "choice " + path + "/workload/direction";
      if ((adapter == "T06" || adapter == "T07" || adapter == "T10" || adapter == "T12" || adapter == "T13" ||
           adapter == "T18" || adapter == "T19" || adapter == "T20" || adapter == "T21" ||
           adapter == "T22") &&
          object["placement"] != "same_host")
        return "combination " + path + "/placement";
    }
    auto count = variants.size();
    for (auto factor : {"payload_bytes", "rate_per_second", "devices"}) {
      auto length = workload[factor].toArray().size();
      if (!length || count > 2000 / length)
        return "capacity " + path + "/workload/" + factor;
      auto list = workload[factor].toArray();
      QSet<int> seen;
      for (int i = 0; i < length; ++i) {
        auto n = list.at(i).toInt();
        if (!idle && QString::fromLatin1(factor) == "rate_per_second" && n == 0)
          return "range " + path + "/workload/rate_per_second/" + QString::number(i);
        if (scenario == "S03" && QString::fromLatin1(factor) == "rate_per_second" && n != 10 && n != 100 &&
            n != 1000 && n != 10000)
          return "choice " + path + "/workload/rate_per_second/" + QString::number(i);
        if (seen.contains(n))
          return "duplicate " + path + "/workload/" + factor + "/" + QString::number(i);
        seen.insert(n);
      }
      count *= length;
    }
    if (count > 2000 / object["repetitions"].toInt())
      return "capacity " + path + "/repetitions";
    const auto corpus = workload["corpus"].toString();
    const auto sizes = workload["payload_bytes"].toArray();
    for (const auto &size : sizes)
      if ((corpus == "empty" && size.toInt() != 0) ||
          (corpus != "empty" && corpus != "bytes" && size.toInt() < 128))
        return "combination " + path + "/workload/corpus";
  }
  if (object.contains("content_sha256")) {
    const auto corpus = object["corpus"].toString();
    const auto body = object["body"].toObject();
    auto actual = corpus == "empty"   ? 0
                  : corpus == "bytes" ? body["hex"].toString().size() / 2
                                      : canonical(body).size();
    if (object["actual_bytes"].toInt() != actual || object["payload_bytes"].toInt() != actual)
      return "size " + path + "/actual_bytes";
  }
  for (auto name : {"content_sha256", "environment_sha256"}) {
    if (object.contains(name)) {
      auto copy = object;
      const auto expected = copy.take(name).toString();
      if (expected != digest(copy))
        return "checksum " + path + "/" + name;
    }
  }
  if (object.contains("builds") && digest(object["builds"]) != object["builds_sha256"].toString())
    return "checksum " + path + "/builds_sha256";
  return {};
}
} // namespace

Contract::Contract(const QByteArray &data) : definitions(QJsonDocument::fromJson(data).object()) {}

QString Contract::check(QJsonValue rule, const QJsonValue &value, const QString &path) const {
  if (rule.isString() && definitions.contains(rule.toString()))
    rule = definitions.value(rule.toString());
  if (rule.isString())
    return scalar(rule.toString(), value, path);
  if (rule.isArray()) {
    const auto limits = rule.toArray();
    const auto lower = limits.at(0).toInt();
    const auto upper = limits.at(1).toInt();
    if (limits.size() == 2) {
      auto n = value.toDouble();
      if (!value.isDouble() || !std::isfinite(n) || std::trunc(n) != n || n < lower || n > upper)
        return "range " + path;
      return {};
    }
    const auto list = value.toArray();
    if (!value.isArray() || list.size() < lower || list.size() > upper)
      return "length " + path;
    for (qsizetype i = 0; i < list.size(); ++i)
      if (auto error = check(limits.at(2), list.at(i), path + "/" + QString::number(i)); !error.isEmpty())
        return error;
    return {};
  }
  if (!rule.isObject() || !value.isObject())
    return "object " + (path.isEmpty() ? QString("/") : path);
  const auto fields = rule.toObject();
  const auto obj = value.toObject();
  for (const auto &key : obj.keys())
    if (key.endsWith('?') || (!fields.contains(key) && !fields.contains(key + "?")))
      return "unknown " + path + "/" + pointer(key);
  for (auto it = fields.begin(); it != fields.end(); ++it) {
    auto key = it.key();
    const bool optional = key.endsWith('?');
    if (optional)
      key.chop(1);
    auto fieldPath = path + "/" + key;
    if (!obj.contains(key)) {
      if (!optional)
        return "required " + fieldPath;
      continue;
    }
    QJsonValue type = it.value();
    if (type == "by_corpus") {
      const auto corpus = obj.value("corpus").toString();
      if (!definitions["corpus"].toString().split('|').contains(corpus))
        return "choice " + path + "/corpus";
      type = corpus;
    }
    if (auto error = check(type, obj.value(key), fieldPath); !error.isEmpty())
      return error;
  }
  return semantic(obj, path);
}

std::expected<QJsonObject, QString> Contract::read(const QString &kind, const QByteArray &data) const {
  if (data.size() > 4194304 || data.startsWith("\xef\xbb\xbf") || !data.isValidUtf8())
    return std::unexpected(QString("syntax /"));
  const auto input = preserveTextBom(data);
  const auto doc = QJsonDocument::fromJson(input);
  if (!doc.isObject() || !definitions.contains(kind))
    return std::unexpected(QString("syntax /"));
  if (auto error = Keys(input).scan(); !error.isEmpty())
    return std::unexpected(error);
  if (auto error = check(kind, doc.object(), {}); !error.isEmpty())
    return std::unexpected(error);
  return doc.object();
}

std::expected<QJsonObject, QString> Contract::resolve(const QJsonObject &request,
                                                      const QJsonObject &profile) const {
  if (auto error = check(QString("request"), request, {}); !error.isEmpty())
    return std::unexpected(error);
  if (auto error = check(QString("profile"), profile, {}); !error.isEmpty())
    return std::unexpected(error);
  QJsonObject plan{{"schema_version", 1}, {"parameters", normalizedRequest(request)}, {"settings", profile}};
  if (auto error = validatePlan(plan, {}); !error.isEmpty())
    return std::unexpected(error);
  return plan;
}
} // namespace benchmark
