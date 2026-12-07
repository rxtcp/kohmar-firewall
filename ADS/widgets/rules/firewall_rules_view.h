/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADS_FIREWALL_RULES_VIEW_H
#define ADS_FIREWALL_RULES_VIEW_H

#include "rule_table.h"
#include "../../../Runtime/application.h"

#include <QCoreApplication>
#include <QPointer>

class QLabel;
class QMainWindow;
class RulesForm;

namespace Ui {
class MainWindow;
}

class FirewallRulesView : public QObject {
  Q_DECLARE_TR_FUNCTIONS(MainWindow)

public:
  FirewallRulesView(QMainWindow &window, Ui::MainWindow &view, AdsApplication &application);
  ~FirewallRulesView() override;

  void show();
  void toggleFiltering();

private:
  void updateSavedPolicy(const std::optional<PolicyOperations::SavedPolicy> &result);
  void updateFirewall(const std::optional<PolicyOperations::FirewallView> &inspection, bool changed);
  void updateFirewallView(std::optional<policy::FilterState> state,
                          const std::optional<policy::AppliedPolicy> &saved);
  void refreshVisibleRules();

  QMainWindow &window;
  Ui::MainWindow *ui;
  AdsApplication &application;
  QList<rule_table::Row> userRules;
  std::optional<policy::FilterState> firewallSnapshot;
  std::optional<policy::AppliedPolicy> installedSavedRules;
  QLabel *firewallStatus = nullptr;
  QString savedPolicyNotice;
  QPointer<RulesForm> rulesForm;
  bool filteringPaused = true;
};

#endif
