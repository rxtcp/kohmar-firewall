#pragma once

#include "contract.h"
#include <QJsonArray>
#include <QMap>
#include <algorithm>
#include <stdexcept>
#include <utility>
#include <vector>

namespace benchmark {
class ScenarioPolicy {
public:
  QJsonObject execute(const QJsonObject &body, quint64 seed, int repeat) {
    const auto action = body["policy_action"].toString();
    const auto id = body["rule_id"].toInt();
    const auto priority = body["priority"].toInt();
    const bool current = body["expected_version"].toString().toULongLong() == version;
    QJsonArray cells;
    if (current) {
      if (action == "create") {
        rules.insert(id, Rule{id, priority, true});
        ++version;
      } else if (action == "edit" || action == "reorder") {
        auto rule = rules.find(id);
        if (rule == rules.end())
          throw std::invalid_argument("policy_rule");
        rule->priority = priority;
        if (action == "edit")
          rule->enabled = false;
        ++version;
      } else if (action == "delete") {
        rules.remove(id);
        ++version;
      } else if (action == "model_snapshot") {
        for (int cell = 0; cell < 4; ++cell)
          cells.append(modelCell(seed, repeat, cell));
      } else if (action == "model_cell") {
        cells.append(modelCell(seed, repeat, id));
      }
    }
    std::vector<Rule> ordered(rules.begin(), rules.end());
    std::ranges::sort(ordered, {}, [](const Rule &rule) { return std::pair{rule.priority, rule.id}; });
    QJsonArray snapshot;
    for (const auto &rule : ordered)
      snapshot.append(
          QJsonObject{{"rule_id", rule.id}, {"priority", rule.priority}, {"enabled", rule.enabled}});
    return {{"status", current ? "applied" : "rejected"},
            {"state_version", QString::number(version)},
            {"rules", snapshot},
            {"cells", cells}};
  }

private:
  struct Rule {
    int id;
    int priority;
    bool enabled;
  };

  static QJsonObject modelCell(quint64 seed, int repeat, int cell) {
    const auto value = word(seed, repeat, cell);
    QJsonArray weights;
    for (int i = 0; i < 8; ++i)
      weights.append(int((value >> (i * 8)) & 255) - 128);
    return {{"row", cell / 2}, {"column", cell % 2}, {"weights_milli", weights}};
  }

  quint64 version{};
  QMap<int, Rule> rules;
};
} // namespace benchmark
