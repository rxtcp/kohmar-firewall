#include "device_commands.h"

#include "../../ADS/messages/policy_message.h"
#include "../../Runtime/application.h"
#include "device_protocol.h"

#include <QCoreApplication>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFile>
#include <QHostAddress>
#include <QJsonDocument>
#include <QPointer>
#include <QSaveFile>
#include <QUuid>

#include <limits>

namespace device {
namespace {
using Status = PolicyOperations::Status;

std::optional<policy::CreateRule> readRule(const QJsonObject &input) {
  bool valid = true;
  const auto endpoint = [&valid](const QJsonValue &value, QString &name,
                                 unsigned &prefix) -> std::optional<std::uint32_t> {
    name = value.toString().trimmed();
    if (name.isEmpty())
      return {};
    const bool subnet = name.contains('/');
    prefix = policy::extractPrefix(name);
    bool ipv4 = false;
    const auto address = QHostAddress(name).toIPv4Address(&ipv4);
    if (!ipv4) {
      if (subnet || name == "-" || name.contains(':'))
        valid = false;
      return {};
    }
    if (!prefix && !address) {
      prefix = 32;
      name.clear();
      return {};
    }
    name.clear();
    return address;
  };
  const auto port = [](const QJsonValue &value, bool &valid) -> std::optional<std::uint16_t> {
    if (value.isNull() || value.isUndefined())
      return {};
    const int number = value.toInt(-1);
    if (number < 0 || number > 65535) {
      valid = false;
      return {};
    }
    return static_cast<std::uint16_t>(number);
  };
  QString sourceName, destinationName;
  unsigned sourcePrefix = 32, destinationPrefix = 32;
  const auto direction = input.value("direction").toInt(-1);
  const auto protocol = input.value("protocol").toInt(-1);
  const auto verdict = input.value("verdict").toInt(-1);
  if ((direction != 1 && direction != 2) || protocol < 0 || protocol > 3 || verdict < 0 || verdict > 1)
    return {};
  const policy::RuleMatch match{policy::Direction(direction),
                                endpoint(input.value("source"), sourceName, sourcePrefix),
                                endpoint(input.value("destination"), destinationName, destinationPrefix),
                                port(input.value("source_port"), valid),
                                port(input.value("destination_port"), valid),
                                policy::Protocol(protocol),
                                policy::Verdict(verdict),
                                sourcePrefix,
                                destinationPrefix,
                                input.value("enabled").toBool(true)};
  if (input.contains("enabled") && !input.value("enabled").isBool())
    return {};
  const auto validName = [](const QString &name) {
    return name.isEmpty() || (name.size() <= 253 && policy::DnsEndpoint::isName(name));
  };
  if (!valid || !match.valid() || !validName(sourceName) || !validName(destinationName) ||
      (!input.value("source").isUndefined() && !input.value("source").isNull() &&
       !input.value("source").isString()) ||
      (!input.value("destination").isUndefined() && !input.value("destination").isNull() &&
       !input.value("destination").isString()))
    return {};
  const auto value = input.value("priority");
  const auto priority = value.isNull() || value.isUndefined() ? 0 : value.toInt(-1);
  if (priority < 0)
    return {};
  return policy::CreateRule{match, sourceName, destinationName, {priority}};
}

QJsonArray savedView(const std::optional<policy::SavedPolicy> &saved) {
  QJsonArray result;
  if (saved) {
    for (const auto &rule : saved->rules()) {
      auto entry = matchView(rule.match);
      entry.insert("rule_id", rule.id.value);
      entry.insert("priority", rule.priority.value);
      result.append(entry);
    }
  }
  return result;
}

bool policyChangeObserved(QString type, const QJsonObject &parameters, const QJsonObject &policy) {
  if (policy.isEmpty() || policy.value("version") == parameters.value("version"))
    return false;
  const auto rule = parameters.value("rule").toObject();
  const auto desired = policy.value("desired").toArray();
  const int id = parameters.value("rule_id").toInt();
  if (type == "policy_remove") {
    if (parameters.value("inactive").isObject()) {
      const auto inactive = policy.value("inactive_dns").toArray();
      return std::find(inactive.constBegin(), inactive.constEnd(), parameters.value("inactive")) ==
             inactive.constEnd();
    }
    return id > 0 && std::none_of(desired.constBegin(), desired.constEnd(), [id](const auto &row) {
             return row.toObject().value("rule_id").toInt() == id;
           });
  }
  const auto criteria = readRule(rule);
  if (!criteria)
    return false;
  return std::any_of(desired.constBegin(), desired.constEnd(), [&](const auto &entry) {
    const auto row = entry.toObject();
    if (type == "policy_edit" && row.value("rule_id").toInt() != id)
      return false;
    const auto observed = readRule(row);
    if (!observed)
      return false;
    auto match = observed->match;
    if (!criteria->sourceName.isEmpty()) {
      if (policy::DnsEndpoint::canonicalName(criteria->sourceName) !=
          policy::DnsEndpoint::canonicalName(row.value("source_name").toString()))
        return false;
      match.source.reset();
    }
    if (!criteria->destinationName.isEmpty()) {
      if (policy::DnsEndpoint::canonicalName(criteria->destinationName) !=
          policy::DnsEndpoint::canonicalName(row.value("destination_name").toString()))
        return false;
      match.destination.reset();
    }
    return match == criteria->match &&
           (criteria->priority.value == 0 || criteria->priority == observed->priority);
  });
}

QString digest(const QJsonArray &data) {
  return QString::fromLatin1(
      QCryptographicHash::hash(QJsonDocument(data).toJson(QJsonDocument::Compact), QCryptographicHash::Sha256)
          .toHex());
}

QJsonObject settingsView(const detection::Settings &settings) {
  return {{"tcp_depth", settings.tcpDepth},
          {"tcp_threshold", settings.tcpThreshold},
          {"tcp_ports", int(settings.tcpDropPorts)},
          {"tcp_rules", settings.tcpRules},
          {"flow_window", settings.flowWindow},
          {"flow_threshold", settings.flowThreshold},
          {"flow_rules", settings.flowRules},
          {"tcp_feedback", settings.training.tcpFeedback},
          {"som_iterations", settings.training.somIterations},
          {"som_radius", settings.training.somRadius},
          {"som_rate", settings.training.somRate}};
}

std::optional<detection::Settings> readSettings(const QJsonObject &values) {
  if (!values.value("tcp_rules").isBool() || !values.value("flow_rules").isBool())
    return {};
  const auto integer = [&](const char *key) { return values.value(key).toInt(-1); };
  detection::Settings settings{};
  settings.tcpDepth = integer("tcp_depth");
  settings.tcpThreshold = integer("tcp_threshold");
  settings.tcpDropPorts = detection::TcpReactionPorts(integer("tcp_ports"));
  settings.tcpRules = values.value("tcp_rules").toBool();
  settings.flowWindow = integer("flow_window");
  settings.flowThreshold = integer("flow_threshold");
  settings.flowRules = values.value("flow_rules").toBool();
  settings.training.tcpFeedback = values.value("tcp_feedback").toDouble(-1);
  settings.training.somIterations = integer("som_iterations");
  settings.training.somRadius = integer("som_radius");
  settings.training.somRate = values.value("som_rate").toDouble(-1);
  return settings;
}
} // namespace

Commands::Commands(AdsApplication &application, QString device, QString boot, QString journal,
                   Lifecycle lifecycle)
    : application(application), device(std::move(device)), boot(std::move(boot)), journal(std::move(journal)),
      lifecycle(std::move(lifecycle)), tcp(application.tcpTraining()), som(application.flowTraining()) {
  connect(&watchdog, &QTimer::timeout, this, &Commands::checkGuard);
  watchdog.setInterval(500);
  QFile file(this->journal);
  if (file.exists()) {
    if (file.open(QIODevice::ReadOnly) && file.size() <= 4 * maxBodyBytes) {
      const auto document = QJsonDocument::fromJson(file.readAll());
      journalAvailable = document.isObject();
      records = document.object();
    } else {
      journalAvailable = false;
    }
  }
  connect(&application.automaticPolicy(), &AutomaticPolicy::observed, this, &Commands::reconcileWithdrawals);
  connect(&application, &AdsApplication::savedPolicyUpdated, this, [this](const auto &saved) {
    if (!saved || !saved->loaded())
      return;
    QJsonArray rows;
    for (const auto &row : saved->rules) {
      auto view = matchView(row.rule.match);
      view.insert("rule_id", row.rule.id.value);
      view.insert("priority", row.rule.priority.value);
      view.insert("source_name", row.sourceName);
      view.insert("destination_name", row.destinationName);
      rows.append(view);
    }
    QJsonArray inactive;
    for (const auto &row : saved->inactive) {
      auto view = matchView(row.match);
      view.insert("priority", row.selector.priority.value);
      view.insert("source_name", row.selector.source.name);
      view.insert("destination_name", row.selector.destination.name);
      inactive.append(view);
    }
    policyView = {
        {"desired", rows}, {"version", digest(QJsonArray{rows, inactive})}, {"inactive_dns", inactive}};
  });
  connect(&application, &AdsApplication::firewallUpdated, this, [this](const auto &view, bool changed) {
    filter = view ? view->state : std::nullopt;
    haveObservedRules = view && view->saved.has_value();
    observedRules = {};
    if (haveObservedRules) {
      const auto &rules = *view->saved;
      for (auto current = rules.cbegin(); current != rules.cend(); ++current) {
        auto row = matchView(current->match);
        row.insert("rule_id", current->id.value);
        row.insert("packets_matched", QString::number(current->packetsMatched));
        const auto covered = std::find_if(rules.cbegin(), current, [&](const auto &earlier) {
          return earlier.match.covers(current->match);
        });
        if (covered != current)
          row.insert("covered_by", covered->id.value);
        observedRules.append(row);
      }
    }
    if (guard && guard->phase == "restoring" && filter && filter->hooksActive &&
        (guard->trial ? !filter->enabled : filter->configured && filter->enabled && filter->policyReady)) {
      if (guard->trial)
        complete(guard->id, "rejected", {}, {{"reason", "trial_rolled_back"}});
      guard->phase = "restored";
      watchdog.stop();
    }
    if (changed && !running.isEmpty()) {
      const auto command = records.value(running).toObject().value("command").toObject();
      if (command.value("type") == "filter" || command.value("type") == "firewall_mode") {
        if (filterMatches(command)) {
          if (guard && guard->id == running && guard->trial) {
            guard->phase = "checking";
            complete(running, "pending", {}, {{"reason", "verifying_link"}});
          } else {
            if (guard && guard->id == running)
              guard->phase = "monitoring";
            complete(running, "applied");
          }
        } else if (view && view->change == Status::Rejected) {
          if (guard && guard->id == running) {
            guard.reset();
            watchdog.stop();
          }
          complete(running, "rejected", {}, {{"reason", "filter_rejected"}});
        } else
          complete(running, "pending", {}, {{"reason", "filter_unconfirmed"}});
      }
    }
  });
}

QJsonObject Commands::snapshot() const {
  auto policy = policyView;
  const auto sync = application.policySynchronization();
  auto confirmed = savedView(sync.lastConfirmed);
  if (haveObservedRules) {
    for (const auto &entry : observedRules) {
      const auto row = entry.toObject();
      for (int index = 0; index < confirmed.size(); ++index) {
        auto existing = confirmed.at(index).toObject();
        if (existing.value("rule_id") != row.value("rule_id"))
          continue;
        existing.insert("packets_matched", row.value("packets_matched"));
        if (row.contains("covered_by"))
          existing.insert("covered_by", row.value("covered_by"));
        confirmed.replace(index, existing);
        break;
      }
    }
  }
  policy.insert("confirmed", confirmed);
  if (sync.lastConfirmed)
    policy.insert("confirmed_version", digest(savedView(sync.lastConfirmed)));
  if (const auto age = sync.confirmationAge())
    policy.insert("confirmation_age_ms", QString::number(age->count()));
  if (sync.issue)
    policy.insert("issue", policyPublicationMessage(*sync.issue));
  const auto map = application.somMap();
  QJsonArray cells;
  for (const double value : map.cells)
    cells.append(value);
  return {{"daemon_running", true},
          {"mode_guard", guardView()},
          {"module_loaded", filter ? QJsonValue(true) : QJsonValue()},
          {"policy", policy},
          {"settings", settingsView(application.settings().values())},
          {"training", QJsonObject{{"tcp_recording", tcpRecording},
                                   {"som_recording", somRecording},
                                   {"saving", training.running()}}},
          {"som", QJsonObject{{"rows", map.rows},
                              {"columns", map.columns},
                              {"scores", cells},
                              {"version", QString::number(static_cast<quint64>(map.version))},
                              {"winner", map.winner ? QJsonValue(*map.winner) : QJsonValue()}}},
          {"command_journal_available", journalAvailable}};
}

bool Commands::persist(QJsonObject next) {
  QSaveFile file(journal);
  const auto bytes = QJsonDocument(next).toJson(QJsonDocument::Compact);
  if (bytes.size() > 4 * maxBodyBytes || !file.open(QIODevice::WriteOnly) ||
      !file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner) ||
      file.write(bytes) != bytes.size() || !file.commit()) {
    qWarning("adsd could not persist the web command journal");
    journalAvailable = false;
    return false;
  }
  records = std::move(next);
  return true;
}

QJsonArray Commands::results() const {
  QJsonArray result;
  for (auto entry = records.constBegin(); entry != records.constEnd() && result.size() < maxBatch; ++entry) {
    const auto outcome = entry.value().toObject().value("result");
    if (acknowledged.value(entry.key()) != outcome)
      result.append(outcome);
  }
  return result;
}

void Commands::complete(const QString &id, QString status, QString detail, QJsonObject data) {
  // Callers can pass running itself, so take a copy before clearing it.
  const QString commandId = id;
  auto record = records.value(commandId).toObject();
  data.insert("command_id", commandId);
  data.insert("status", status);
  data.insert("detail", detail.left(512));
  record.insert("result", data);
  auto next = records;
  next.insert(commandId, record);
  if (journalAvailable)
    persist(std::move(next));
  if (running == commandId)
    running.clear();
}

void Commands::reconcileWithdrawals() {
  // Only a successful read from the kernel proves absence. A new journal starts with an empty cache.
  const auto installed = application.automaticPolicy().installedRules();
  for (const auto &id : records.keys()) {
    const auto record = records.value(id).toObject();
    const auto command = record.value("command").toObject();
    const auto type = command.value("type").toString();
    const auto parameters = command.value("parameters").toObject();
    auto result = record.value("result").toObject();
    if (id == running || result.value("status") != "pending" || command.value("device_id") != device ||
        (type != "correct" && type != "revoke"))
      continue;
    // A prepared correction has already decided whether feedback was needed. Never run it twice.
    if (type == "correct" && !result.value("feedback_saved").isBool())
      continue;
    const auto ruleId = type == "correct" ? result.value("rule_id") : parameters.value("rule_id");
    if (!ruleId.isDouble() || !parameters.value("boot_id").isString())
      continue;
    if (std::none_of(installed.cbegin(), installed.cend(),
                     [&](const auto &rule) { return rule.id.value == ruleId.toInt(); })) {
      result.insert("boot_id", parameters.value("boot_id"));
      complete(id, "applied", "Observed automatic rule withdrawal", result);
    }
  }
}

bool Commands::filterMatches(const QJsonObject &command) const {
  if (!filter)
    return false;
  const auto parameters = command.value("parameters").toObject();
  if (command.value("type") == "filter")
    return parameters.value("enabled") == filter->enabled && (!filter->enabled || filter->configured);
  if (command.value("type") != "firewall_mode" || !filter->hooksActive ||
      !application.captureStatistics().captureActive)
    return false;
  const auto mode = parameters.value("mode");
  return mode == "monitoring"
             ? !filter->enabled
             : mode == "protection" && filter->enabled && filter->configured && filter->policyReady;
}

void Commands::reconcile() {
  const auto keys = records.keys();
  for (const auto &id : keys) {
    const auto record = records.value(id).toObject();
    const auto result = record.value("result").toObject();
    if (id == running || result.value("status") != "pending")
      continue;
    const auto command = record.value("command").toObject();
    const auto type = command.value("type").toString();
    const auto parameters = command.value("parameters").toObject();
    if (guard && guard->id == id) {
      if (guard->phase == "applying" && filterMatches(command)) {
        guard->phase = guard->trial ? "checking" : "monitoring";
        if (guard->trial)
          complete(id, "pending", {}, {{"reason", "verifying_link"}});
      }
      if (guard->trial || guard->phase != "monitoring")
        continue;
    }
    if ((type != "firewall_mode" || parameters.value("boot_id") == boot || id == lifecycle.resumeId) &&
        filterMatches(command))
      complete(id, "applied", "Observed requested filter state");
    if (type == "settings" && settingsView(application.settings().values()) == parameters)
      complete(id, "applied", "Observed requested settings");
    if (type.startsWith("policy_")) {
      const auto sync = application.policySynchronization();
      if (!application.policyRefreshActive() && sync.lastConfirmed && sync.desired && !sync.issue &&
          savedView(sync.lastConfirmed) == savedView(sync.desired) &&
          (type == "policy_sync" || result.value("desired_hash") == digest(savedView(sync.desired)) ||
           (!result.contains("desired_hash") && policyChangeObserved(type, parameters, policyView))))
        complete(id, "applied", "Observed confirmed policy");
    }
  }
}

QJsonObject Commands::guardView() const {
  if (!guard)
    return {};
  const auto left = std::chrono::ceil<std::chrono::seconds>(guard->deadline - lifecycle.now()).count();
  return {{"phase", guard->phase},
          {"command_id", guard->id},
          {"seconds_left", int(std::max<qint64>(0, left))},
          {"restore_mode",
           guard->trial ? (guard->id == lifecycle.resumeId ? "stopped" : "monitoring") : "protection"}};
}

void Commands::checkGuard() {
  if (!guard || guard->phase == "restored" || lifecycle.now() < guard->deadline)
    return;
  guard->phase = "restoring";
  if (guard->trial && guard->id == lifecycle.resumeId) {
    QCoreApplication::exit(43);
    return;
  }
  if (application.policyRefreshActive())
    return;
  if (!guard->trial) {
    const auto sync = application.policySynchronization();
    if (!sync.lastConfirmed || sync.issue)
      return;
  }
  // An unavailable or busy kernel is retried until the reported state matches.
  application.setFiltering(!guard->trial);
}

void Commands::acceptTrial(const QJsonObject &receipt) {
  if (!guard || !guard->trial || guard->phase != "checking" || lifecycle.now() >= guard->deadline ||
      receipt.value("command_id") != guard->id || receipt.value("reason") != "verifying_link" ||
      QJsonValue(receipt) != records.value(guard->id).toObject().value("result"))
    return;
  if (guard->id == lifecycle.resumeId) {
    QSaveFile marker(lifecycle.stopRequest + ".confirmed");
    const auto bytes = guard->id.toUtf8();
    if (!marker.open(QIODevice::WriteOnly) || marker.write(bytes) != bytes.size() || !marker.commit())
      return;
  }
  complete(guard->id, "applied", {}, {{"reason", "link_verified"}});
  watchdog.stop();
  guard.reset();
}

bool Commands::handOff(const QString &id, const QJsonObject &parameters) {
  // Leave the launcher's command deliverable during startup. Report a failure if startup stalls.
  if (parameters.value("mode") != "stopped")
    return id == lifecycle.resumeId && !resumeDeadline.hasExpired() &&
           (application.policyRefreshActive() || !filter || !application.captureStatistics().captureActive ||
            (parameters.value("mode") == "protection" && !filter->policyReady));

  if (parameters.size() != 2 + int(parameters.value("reason").isString()) ||
      parameters.value("boot_id") != boot || tcpRecording || somRecording || training.running() ||
      application.policyRefreshActive())
    return false;

  // The atomic marker is the launcher's receipt. Only it can confirm module removal.
  QSaveFile marker(lifecycle.stopRequest);
  const auto bytes = id.toUtf8();
  if (!marker.open(QIODevice::WriteOnly) || marker.write(bytes) != bytes.size() || !marker.commit())
    return false;
  QCoreApplication::exit(42);
  return true;
}

void Commands::receive(const QJsonArray &commands, const QJsonArray &acknowledgements) {
  for (const auto &item : acknowledgements) {
    const auto outcome = item.toObject();
    acknowledged.insert(outcome.value("command_id").toString(), outcome);
    acceptTrial(outcome);
  }
  reconcile();
  if (!running.isEmpty() || !journalAvailable ||
      (guard && (guard->phase == "restoring" || (guard->trial && guard->phase != "restored"))))
    return;
  for (const auto &item : commands) {
    auto command = item.toObject();
    // Delivery and response metadata do not participate in command identity.
    command.remove("status");
    command.remove("detail");
    const auto id = command.value("command_id").toString();
    if (QUuid(id).isNull() || command.value("device_id") != device)
      continue;
    if (records.contains(id)) {
      if (records.value(id).toObject().value("command") == command)
        acknowledged.remove(id);
      continue;
    }
    const auto expiry = QDateTime::fromString(command.value("expires_at").toString(), Qt::ISODateWithMs);
    if (command.value("type") == "firewall_mode" && managed() && expiry > QDateTime::currentDateTimeUtc() &&
        handOff(id, command.value("parameters").toObject()))
      return;
    QJsonObject next;
    for (auto entry = records.constBegin(); entry != records.constEnd(); ++entry) {
      const auto saved = entry.value().toObject();
      const auto expires = QDateTime::fromString(
          saved.value("command").toObject().value("expires_at").toString(), Qt::ISODateWithMs);
      if (saved.value("result").toObject().value("status") == "pending" ||
          expires.addDays(1) > QDateTime::currentDateTimeUtc())
        next.insert(entry.key(), saved);
      else
        acknowledged.remove(entry.key());
    }
    if (next.size() >= 512)
      return;
    next.insert(id, QJsonObject{{"command", command},
                                {"result", QJsonObject{{"command_id", id},
                                                       {"status", "pending"},
                                                       {"detail", "Local outcome has not been confirmed"}}}});
    if (!persist(std::move(next)))
      return;
    if (!expiry.isValid() || expiry <= QDateTime::currentDateTimeUtc()) {
      complete(id, "expired", "Command expired before execution");
      continue;
    }
    running = id;
    execute(id, command.value("type").toString(), command.value("parameters").toObject());
    break;
  }
}

void Commands::execute(const QString &id, const QString &type, const QJsonObject &parameters) {
  const auto reject = [this, &id](QString detail) { complete(id, "rejected", std::move(detail)); };
  if (type == "firewall_mode") {
    const auto rejectMode = [this, &id](QString reason) {
      complete(id, "rejected", {}, {{"reason", reason}});
    };
    const auto mode = parameters.value("mode");
    const bool trial = parameters.value("trial").toBool();
    const int duration = parameters.value("duration_seconds").toInt();
    const bool timed = parameters.contains("duration_seconds");
    const bool protecting = filter && filter->configured && filter->enabled && filter->policyReady;
    if (parameters.size() != 2 + int(parameters.value("reason").isString()) + int(trial) + int(timed) ||
        (parameters.value("boot_id") != boot && !(managed() && id == lifecycle.resumeId))) {
      rejectMode("stale_boot");
    } else if ((trial && (mode != "protection" || protecting)) ||
               (timed && (mode != "monitoring" || !protecting || (duration != 300 && duration != 1800)))) {
      rejectMode("guard_invalid");
    } else if (mode == "stopped") {
      if (!managed())
        rejectMode("supervisor_unavailable");
      else if (tcpRecording || somRecording || training.running())
        rejectMode("training_active");
      else if (application.policyRefreshActive())
        rejectMode("policy_busy");
      else
        rejectMode("stop_request_failed");
    } else if ((mode != "protection" && mode != "monitoring") || !filter || !filter->hooksActive ||
               !application.captureStatistics().captureActive) {
      rejectMode("capture_unavailable");
    } else {
      const auto sync = application.policySynchronization();
      if (mode == "protection" &&
          (!filter->policyReady || !sync.lastConfirmed || sync.issue || application.policyRefreshActive()))
        rejectMode("policy_unconfirmed");
      else if (!application.setFiltering(mode == "protection"))
        rejectMode("filter_busy");
      else if (trial || timed) {
        guard = Guard{id, trial, lifecycle.now() + std::chrono::seconds(trial ? 30 : duration), "applying"};
        watchdog.start();
      } else {
        watchdog.stop();
        guard.reset();
      }
    }
    return;
  }
  if (type == "filter") {
    if (parameters.value("enabled").toBool() && !filter && application.policyOperations().hasKernel()) {
      // A legacy resume may only unpause an already configured filter.
      connect(
          &application, &AdsApplication::firewallUpdated, this,
          [this, id] {
            if (!filter || !filter->configured)
              complete(id, "rejected", "Filter is not configured");
            else if (filter->enabled)
              complete(id, "applied");
            else if (!application.setFiltering(true))
              complete(id, "rejected", "Filter is unavailable or busy");
          },
          Qt::SingleShotConnection);
      application.refreshFirewallStatus();
      return;
    }
    if (!parameters.value("enabled").isBool() ||
        (parameters.value("enabled").toBool() && (!filter || !filter->configured)) ||
        !application.setFiltering(parameters.value("enabled").toBool()))
      reject("Filter operation invalid, unavailable or busy");
    return;
  }
  if (type == "policy_sync") {
    if (application.policyRefreshActive()) {
      reject("Policy operation is busy");
      return;
    }
    application.synchronizePolicy(true);
    complete(id, "pending", "Waiting for policy readback");
    return;
  }
  if (type.startsWith("policy_")) {
    if (!policyView.contains("version") || parameters.value("version") != policyView.value("version")) {
      reject("Saved policy revision changed");
      return;
    }
    const policy::RuleId rule{parameters.value("rule_id").toInt()};
    auto criteria = readRule(parameters.value("rule").toObject());
    if (type == "policy_edit" && criteria) {
      // The edit scenario changes a selected resolved pair. Keep the chosen address
      // when the selector name is unchanged.
      for (const auto &entry : policyView.value("desired").toArray()) {
        const auto row = entry.toObject();
        if (row.value("rule_id").toInt() != rule.value)
          continue;
        const auto retain = [&](const QString &requested, const char *name,
                                const char *address) -> std::optional<std::uint32_t> {
          if (requested.isEmpty() || policy::DnsEndpoint::canonicalName(requested) !=
                                         policy::DnsEndpoint::canonicalName(row.value(name).toString()))
            return {};
          bool valid = false;
          const auto resolved = QHostAddress(row.value(address).toString()).toIPv4Address(&valid);
          return valid ? std::optional{resolved} : std::nullopt;
        };
        if (!criteria->match.source)
          criteria->match.source = retain(criteria->sourceName, "source_name", "source");
        if (!criteria->match.destination)
          criteria->match.destination = retain(criteria->destinationName, "destination_name", "destination");
        break;
      }
      if ((!criteria->sourceName.isEmpty() && !criteria->match.source) ||
          (!criteria->destinationName.isEmpty() && !criteria->match.destination))
        criteria.reset();
    }
    std::optional<policy::PolicyChange> change;
    if (type == "policy_reorder" && parameters.value("order").isArray()) {
      policy::ReorderRules reorder;
      for (const auto &value : parameters.value("order").toArray())
        reorder.order.append(policy::RuleId{value.toInt()});
      change = std::move(reorder);
    }
    if (type == "policy_create" && criteria)
      change = QList<policy::CreateRule>{*criteria};
    if (type == "policy_edit" && rule.value > 0 && criteria)
      change = policy::EditRule{rule, *criteria};
    if (type == "policy_remove" && rule.value > 0)
      change = policy::RemoveRule{rule};
    if (type == "policy_remove" && parameters.value("inactive").isObject()) {
      auto inactive = parameters.value("inactive").toObject();
      const auto selectors = policyView.value("inactive_dns").toArray();
      const auto selected = std::find(selectors.constBegin(), selectors.constEnd(), inactive);
      if (selected != selectors.constEnd()) {
        const auto source = inactive.value("source_name").toString();
        const auto destination = inactive.value("destination_name").toString();
        const auto literal = [&](const char *name) { return inactive.value(name).toString("-"); };
        const auto match = readRule(inactive);
        if (match) {
          policy::DnsSelector selector{{source, literal("source")},
                                       {destination, literal("destination")},
                                       {inactive.value("priority").toInt()}};
          change = policy::RemoveRule{policy::InactiveDnsSelector{selector, match->match}};
        }
      }
    }
    if (!change || !application.submitPolicyChange(*change, *this, [this, id](const auto &result) {
          if (!result) {
            complete(id, "pending", "Missing publication result");
            return;
          }
          if (result->status == Status::Applied) {
            complete(id, "applied");
          } else if (result->status == Status::Rejected) {
            const auto reason = result->issue ? policyPublicationMessage(*result->issue)
                                              : QStringLiteral("Saved policy rejected, reason %1")
                                                    .arg(result->error ? int(*result->error) : -1);
            complete(id, "rejected", reason);
          } else {
            complete(id, "pending", "Saved policy awaits kernel readback",
                     {{"desired_hash", digest(savedView(result->desired))}});
          }
        }))
      reject("Invalid rule or policy operation is busy");
    return;
  }
  const QPointer<Commands> self(this);
  if (type == "settings") {
    const auto settings = readSettings(parameters);
    if (!settings) {
      reject("Missing or invalid settings fields");
      return;
    }
    const auto rejected = application.settings().apply(*settings, [self, id](const auto &result) {
      if (self)
        self->complete(id, result.applied() ? "applied" : "rejected", result.detail);
    });
    if (rejected == DetectionSettings::Rejection::OutOfRange)
      reject("One or more settings are outside the device's supported range");
    if (rejected == DetectionSettings::Rejection::Busy)
      reject("Settings are already being applied");
    if (rejected == DetectionSettings::Rejection::Stopping)
      reject("Device is stopping");
    return;
  }
  if (type == "correct" || type == "revoke" || type == "confirm_alert") {
    if (parameters.value("boot_id") != boot) {
      reject("Alert or rule belongs to a previous device run");
      return;
    }
    if (type != "revoke") {
      bool valid = false;
      const auto alert = parameters.value("alert_id").toString().toULongLong(&valid);
      if (!valid || !alert) {
        reject("Invalid alert identifier");
        return;
      }
      if (type == "confirm_alert") {
        for (auto detector : {DetectorId::Pst, DetectorId::Som}) {
          const auto history = application.alertHistory(detector);
          if (std::ranges::any_of(history, [alert](const auto &row) { return row.id == AlertId(alert); })) {
            complete(id, "applied", {}, {{"alert_id", QString::number(alert)}});
            return;
          }
        }
        complete(id, "rejected", {}, {{"reason", "alert_unavailable"}});
        return;
      }
      application.correct(AlertId(alert), [self, id](const auto &result) {
        if (!self)
          return;
        const bool corrected = result.status == AlertCorrectionStatus::Corrected ||
                               result.status == AlertCorrectionStatus::PreviousFlowModel;
        QJsonObject data{{"feedback_saved", result.feedbackSaved}};
        if (result.withdrawnRuleId)
          data.insert("rule_id", *result.withdrawnRuleId);
        self->complete(id,
                       corrected                                                    ? "applied"
                       : result.status == AlertCorrectionStatus::RuleRemovalPending ? "pending"
                                                                                    : "rejected",
                       result.error ? result.error->detail
                                    : QStringLiteral("Correction result %1, feedback saved %2")
                                          .arg(int(result.status))
                                          .arg(result.feedbackSaved),
                       data);
      });
    } else {
      const auto rules = application.automaticPolicy().installedRules();
      const auto rule = std::find_if(rules.cbegin(), rules.cend(), [&](const auto &entry) {
        return entry.id.value == parameters.value("rule_id").toInt();
      });
      if (rule == rules.cend()) {
        reject("Automatic rule is no longer observed");
        return;
      }
      application.automaticPolicy().revoke({rule->id, rule->match}, [self, id](bool removed) {
        if (self)
          self->complete(id, removed ? "applied" : "pending",
                         removed ? "" : "Automatic rule withdrawal is unconfirmed");
      });
    }
    return;
  }
  if (type == "som_cell") {
    const auto cell =
        application.somCell(parameters.value("row").toInt(-1), parameters.value("column").toInt(-1));
    if (!cell) {
      reject("SOM cell unavailable");
      return;
    }
    QJsonArray weights;
    for (const auto value : cell->weights)
      weights.append(value);
    complete(id, "applied", {},
             {{"weights", weights},
              {"score", cell->score},
              {"version", QString::number(static_cast<quint64>(cell->version))}});
    return;
  }
  if (training.running()) {
    reject("Training samples are being saved");
    return;
  }
  if (type == "tcp_start") {
    const auto protocol = parameters.value("protocol").toInt();
    if (tcpRecording || protocol < 1 || protocol > 7) {
      reject("Invalid protocol or PST is already recording");
      return;
    }
    tcp.start(detection::LearnProtocol(protocol));
    tcpRecording = true;
  } else if (type == "som_start") {
    const auto label = parameters.value("label").toInt(-1);
    if (somRecording || label < 0) {
      reject("Invalid label or SOM is already recording");
      return;
    }
    som.start(label);
    somRecording = true;
  } else if (type == "training_cancel") {
    tcp.cancel();
    som.cancel();
    tcpRecording = somRecording = false;
  } else if ((type == "tcp_stop" && tcpRecording) || (type == "som_stop" && somRecording)) {
    const bool stopTcp = type == "tcp_stop";
    const bool append = parameters.value("append").toBool(true);
    (stopTcp ? tcpRecording : somRecording) = false;
    training.start(
        this,
        [this, stopTcp, append]() -> std::optional<QString> {
          if (stopTcp) {
            const auto result = tcp.stopAndSave(append);
            if (result.status == TcpTraining::SaveStatus::Saved)
              return {};
            return result.error.isEmpty() ? QStringLiteral("Insufficient PST training samples")
                                          : result.error;
          }
          const bool dropped = som.stop();
          if (const auto failure = som.save(append))
            return failure;
          if (dropped)
            return QStringLiteral("SOM training exceeded the sample limit; retained samples were saved");
          return {};
        },
        [this, id](std::optional<std::optional<QString>> result) {
          if (!result)
            complete(id, "pending", "Training save result unavailable");
          else if (*result)
            complete(id, "rejected", **result);
          else
            complete(id, "applied");
        });
    return;
  } else {
    reject("Unsupported command or recording has already ended");
    return;
  }
  complete(id, "applied");
}
} // namespace device
