#include "automatic_rules.h"

#include <QTime>
#include <algorithm>
#include <limits>

namespace {
constexpr int ruleRole = Qt::UserRole + 1;
constexpr size_t pendingLimit = 128;

struct ObservedRules {
  bool loaded = false;
  QList<Rule> rules;
};

bool samePolicy(const Rule &a, const Rule &b) {
  return a.in_out == b.in_out && a.ip_src == b.ip_src && a.ip_dest == b.ip_dest &&
         a.port_src == b.port_src && a.port_dest == b.port_dest && a.proto == b.proto &&
         a.action == b.action;
}

void addRow(QTableWidget &table, const Rule &rule, bool pending) {
  const auto port = [](int value) {
    return value == -1 ? QStringLiteral("Any") : QString::number(value);
  };
  const QStringList values{QString::number(-qint64(rule.id_rule)),
                           QTime::currentTime().toString("hh:mm:ss"), rule.ip_src,
                           port(rule.port_src), rule.ip_dest, port(rule.port_dest)};
  const int row = table.rowCount();
  table.insertRow(row);
  for (int column = 0; column < values.size(); ++column) {
    auto *item = new QTableWidgetItem(values.at(column));
    item->setFlags(item->flags() & ~Qt::ItemIsEditable);
    if (pending)
      item->setToolTip(QObject::tr("Waiting for confirmation from the kernel"));
    if (column == 0)
      item->setData(Qt::UserRole, rule.id_rule);
    table.setItem(row, column, item);
  }
}
}

AutomaticRules::AutomaticRules(QList<Rule *> &rules, NetLinkManager *kernel, int &nextId, QObject *parent)
    : QObject(parent), rules(rules), kernel(kernel), nextId(nextId) {}

AutomaticRules::~AutomaticRules() { stop(); }

void AutomaticRules::enqueue(Rule rule, QTableWidgetItem &alert, QTableWidget &table) {
  if (!kernel)
    return;
  const Rule *existing = active && samePolicy(active->rule, rule) ? &active->rule : nullptr;
  if (!existing) {
    const auto waiting = std::find_if(unconfirmed.cbegin(), unconfirmed.cend(),
        [&](const Request &request) { return samePolicy(request.rule, rule); });
    if (waiting != unconfirmed.cend())
      existing = &waiting->rule;
  }
  if (!existing) {
    const auto waiting = std::find_if(pending.cbegin(), pending.cend(),
        [&](const Request &request) { return samePolicy(request.rule, rule); });
    if (waiting != pending.cend())
      existing = &waiting->rule;
  }
  if (!existing) {
    const auto installed = std::find_if(rules.cbegin(), rules.cend(),
        [&](const Rule *current) { return samePolicy(*current, rule); });
    if (installed != rules.cend())
      existing = *installed;
  }
  if (existing) {
    alert.setData(ruleRole, QVariant::fromValue(*existing));
    return;
  }
  if (pending.size() + unconfirmed.size() >= pendingLimit || nextId == std::numeric_limits<int>::min()) {
    emit error(tr("Automatic rule queue or ID limit reached."));
    return;
  }
  rule.id_rule = nextId--;
  alert.setData(ruleRole, QVariant::fromValue(rule));
  pending.push_back({std::move(rule), &table});
  startNext();
}

void AutomaticRules::startNext() {
  if (active || pending.empty() || revoking || refreshTask.running())
    return;
  active.reset(new Request(std::move(pending.front())));
  pending.pop_front();
  submitted = true;
  worker.reset(QThread::create([link = kernel, request = active.get()] {
    request->result = link->addAutomaticRule(request->rule);
  }));
  connect(worker.get(), &QThread::finished, this, [this, id = active->rule.id_rule] {
    if (!revoking && active && active->rule.id_rule == id) {
      finishActive();
      startNext();
    }
  }, Qt::QueuedConnection);
  worker->start();
}

void AutomaticRules::finishActive() {
  worker->wait();
  worker.reset();
  auto finished = std::move(active);
  using Result = NetLinkManager::PolicyResult;
  if (finished->result != Result::Applied)
    emit error(tr("The kernel did not confirm automatic rule %1.").arg(-qint64(finished->rule.id_rule)));
  if (finished->result == Result::Rejected)
    return;
  const bool pending = finished->result == Result::Pending;
  if (finished->table) {
    addRow(*finished->table, finished->rule, pending);
    displayedRules.insert(finished->rule.id_rule, finished->table);
  }
  if (pending) {
    unconfirmed.append(*finished);
  } else {
    rules.append(new Rule(finished->rule));
    emit changed();
  }
}

void AutomaticRules::removeDisplay(int id) {
  auto table = displayedRules.take(id);
  if (table) {
    for (int row = 0; row < table->rowCount(); ++row) {
      if (table->item(row, 0)->data(Qt::UserRole).toInt() == id) {
        table->removeRow(row);
        break;
      }
    }
  }
}

void AutomaticRules::refresh() {
  if (!kernel || revoking || active || refreshTask.running())
    return;
  refreshTask.start(this, [link = kernel] {
    QList<Rule *> observed;
    ObservedRules result;
    result.loaded = link->getDynamicRulesFromKernel(&observed);
    for (const auto *entry : observed)
      result.rules.append(*entry);
    qDeleteAll(observed);
    return result;
  }, [this, version = rulesVersion](const std::optional<ObservedRules> &result) {
    if (result && result->loaded && version == rulesVersion) {
      const auto isPresent = [&](const Rule &candidate) {
        return std::any_of(result->rules.cbegin(), result->rules.cend(), [&](const Rule &installed) {
          return installed.id_rule == candidate.id_rule && samePolicy(installed, candidate);
        });
      };
      for (const auto *current : rules)
        if (!isPresent(*current))
          removeDisplay(current->id_rule);
      for (const auto &request : unconfirmed) {
        removeDisplay(request.rule.id_rule);
        if (request.table && isPresent(request.rule)) {
          addRow(*request.table, request.rule, false);
          displayedRules.insert(request.rule.id_rule, request.table);
        }
      }
      unconfirmed.clear();
      qDeleteAll(rules);
      rules.clear();
      for (const auto &rule : result->rules) {
        rules.append(new Rule(rule));
        if (rule.id_rule > std::numeric_limits<int>::min())
          nextId = std::min(nextId, rule.id_rule - 1);
      }
      emit changed();
    }
    startNext();
  });
}

void AutomaticRules::forgetRemovedRule(int id) {
  ++rulesVersion;
  removeDisplay(id);
}

bool AutomaticRules::revoke(const QTableWidgetItem &alert, QTableWidget &) {
  QEventLoop loop;
  std::optional<bool> result;
  revokeAsync(alert, [&](bool removed) {
    result = removed;
    loop.quit();
  });
  if (!result)
    loop.exec(QEventLoop::ExcludeUserInputEvents);
  return result.value_or(false);
}

void AutomaticRules::revokeAsync(const QTableWidgetItem &alert, std::function<void(bool)> finished) {
  const auto associated = alert.data(ruleRole);
  if (!associated.isValid()) {
    finished(true);
    return;
  }
  if (revoking) {
    finished(false);
    return;
  }
  const auto rule = associated.value<Rule>();
  const auto queued = std::find_if(pending.begin(), pending.end(), [&](const Request &r) {
    return r.rule.id_rule == rule.id_rule;
  });
  if (queued != pending.end()) {
    pending.erase(queued);
    finished(true);
    return;
  }
  revoking = true;
  ++rulesVersion;
  revocationTask.start(this, [link = kernel, running = worker.get(), rule] {
    if (running)
      running->wait();
    return link->deleteMatchingRuleFromKernel(rule);
  }, [this, rule, finished = std::move(finished)](std::optional<bool> removed) {
    if (active)
      finishActive();
    revoking = false;
    if (removed.value_or(false)) {
      for (int i = 0; i < rules.size(); ++i) {
        if (rules.at(i)->id_rule == rule.id_rule && samePolicy(*rules.at(i), rule)) {
          delete rules.takeAt(i);
          emit changed();
          break;
        }
      }
      for (int i = unconfirmed.size() - 1; i >= 0; --i)
        if (unconfirmed.at(i).rule.id_rule == rule.id_rule)
          unconfirmed.removeAt(i);
      removeDisplay(rule.id_rule);
      emit revoked(rule.id_rule);
    }
    finished(removed.value_or(false));
    startNext();
  });
}

void AutomaticRules::stop() {
  refreshTask.wait();
  revocationTask.wait();
  pending.clear();
  if (active)
    finishActive();
}

void AutomaticRules::clearKernelRules() {
  Command command{};
  command.action = CLEAR_AUTOMATIC_RULES_COMMAND;
  if (submitted && kernel && !kernel->sendCommand(command))
    qWarning("Could not confirm removal of automatic rules.");
}
