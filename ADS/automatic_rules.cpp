#include "automatic_rules.h"

#include <QTime>
#include <algorithm>
#include <limits>

namespace {
constexpr int ruleRole = Qt::UserRole + 1;
constexpr size_t pendingLimit = 128;

bool samePolicy(const Rule &a, const Rule &b) {
  return a.in_out == b.in_out && a.ip_src == b.ip_src && a.ip_dest == b.ip_dest &&
         a.port_src == b.port_src && a.port_dest == b.port_dest && a.proto == b.proto &&
         a.action == b.action;
}

void addRow(QTableWidget &table, const Rule &rule) {
  const auto port = [](int value) {
    return value == -1 ? QStringLiteral("Any") : QString::number(value);
  };
  const QStringList values{QString::number(-qint64(rule.id_rule)),
                           QTime::currentTime().toString("hh:mm:ss"), rule.ip_src,
                           port(rule.port_src), rule.ip_dest, port(rule.port_dest)};
  const int row = table.rowCount();
  table.insertRow(row);
  for (int column = 0; column < values.size(); ++column)
    table.setItem(row, column, new QTableWidgetItem(values.at(column)));
}
}

AutomaticRules::AutomaticRules(QList<Rule *> &rules, NetLinkManager *kernel, int &nextId, QObject *parent)
    : QObject(parent), rules(rules), kernel(kernel), nextId(nextId) {}

AutomaticRules::~AutomaticRules() { stop(); }

void AutomaticRules::enqueue(Rule rule, QTableWidgetItem &alert, QTableWidget &table) {
  if (!kernel)
    return;
  if ((active && samePolicy(active->rule, rule)) ||
      std::any_of(pending.cbegin(), pending.cend(), [&](const Request &r) { return samePolicy(r.rule, rule); }) ||
      std::any_of(rules.cbegin(), rules.cend(), [&](const Rule *r) { return samePolicy(*r, rule); }))
    return;
  if (pending.size() >= pendingLimit || nextId == std::numeric_limits<int>::min()) {
    emit error(tr("Automatic rule queue or ID limit reached."));
    return;
  }
  rule.id_rule = nextId--;
  alert.setData(ruleRole, QVariant::fromValue(rule));
  pending.push_back({std::move(rule), &table});
  startNext();
}

void AutomaticRules::startNext() {
  if (active || pending.empty())
    return;
  active.reset(new Request(std::move(pending.front())));
  pending.pop_front();
  worker.reset(QThread::create([link = kernel, request = active.get()] {
    request->confirmed = link->sendRuleToKernel(&request->rule);
  }));
  connect(worker.get(), &QThread::finished, this, [this, id = active->rule.id_rule] {
    if (active && active->rule.id_rule == id) {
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
  if (!finished->confirmed) {
    emit error(tr("The kernel did not confirm automatic rule %1.").arg(-qint64(finished->rule.id_rule)));
    return;
  }
  rules.append(new Rule(finished->rule));
  if (finished->table)
    addRow(*finished->table, finished->rule);
  emit changed();
}

bool AutomaticRules::revoke(const QTableWidgetItem &alert, QTableWidget &table) {
  const auto associated = alert.data(ruleRole);
  if (!associated.isValid())
    return true;
  const auto rule = associated.value<Rule>();
  const auto queued = std::find_if(pending.begin(), pending.end(), [&](const Request &r) {
    return r.rule.id_rule == rule.id_rule;
  });
  if (queued != pending.end()) {
    pending.erase(queued);
    return true;
  }
  if (active && active->rule.id_rule == rule.id_rule)
    finishActive();
  const bool removed = kernel->deleteMatchingRuleFromKernel(rule);
  startNext();
  if (!removed)
    return false;

  for (int i = 0; i < rules.size(); ++i) {
    if (rules.at(i)->id_rule == rule.id_rule && samePolicy(*rules.at(i), rule)) {
      delete rules.takeAt(i);
      emit changed();
      break;
    }
  }
  for (int row = 0; row < table.rowCount(); ++row) {
    if (table.item(row, 0)->text().toLongLong() == -qint64(rule.id_rule)) {
      table.removeRow(row);
      break;
    }
  }
  return true;
}

void AutomaticRules::stop() {
  pending.clear();
  if (active)
    finishActive();
}
