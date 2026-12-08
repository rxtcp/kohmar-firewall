/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "firewall_rules_view.h"

#include "automatic_rule_table.h"
#include "../../messages/policy_message.h"
#include "rule_table.h"
#include "rulesform.h"
#include "ui_mainwindow.h"

#include <QLabel>
#include <QMainWindow>
#include <QStatusBar>
#include <algorithm>
#include <utility>

FirewallRulesView::FirewallRulesView(QMainWindow &window, Ui::MainWindow &view, AdsApplication &application)
    : window(window), ui(&view), application(application) {
  const auto initial = application.initializePolicy();
  for (const auto &rule : initial.saved.rules)
    userRules.append(rule_table::project(rule));
  for (const auto &selector : initial.saved.inactive)
    userRules.append(rule_table::project(selector));

  firewallStatus = new QLabel(&window);
  window.statusBar()->addPermanentWidget(firewallStatus);
  if (initial.firewall) {
    if (!initial.saved.loaded())
      window.statusBar()->showMessage(tr("Could not load the saved firewall policy."));
    else if (initial.saved.status != PolicyOperations::Status::Applied)
      window.statusBar()->showMessage(tr("Saved firewall policy is awaiting synchronization."));
    if (!initial.automaticLoaded)
      window.statusBar()->showMessage(tr("Could not read rules from the kernel."));
    updateFirewallView(initial.firewall->state, initial.firewall->saved);
  }

  auto &automaticRules = application.automaticPolicy();
  connect(&automaticRules, &AutomaticPolicy::error, this,
          [this](AutomaticPolicy::Error reason, policy::RuleId id) {
            auto *status = this->window.statusBar();
            switch (reason) {
            case AutomaticPolicy::Error::InvalidRule:
              status->showMessage(tr("Invalid automatic rule."));
              break;
            case AutomaticPolicy::Error::QueueOrIdLimit:
              status->showMessage(tr("Automatic rule queue or ID limit reached."));
              break;
            case AutomaticPolicy::Error::NotConfirmed:
              status->showMessage(tr("The kernel did not confirm automatic rule %1.").arg(-qint64(id.value)));
              break;
            }
          });
  connect(&automaticRules, &AutomaticPolicy::changed, this, &FirewallRulesView::refreshVisibleRules);
  bindAutomaticRuleTable(automaticRules, *ui->tableWidgetGenRules, AutomaticPolicy::Origin::Tcp);
  bindAutomaticRuleTable(automaticRules, *ui->tableWidgetGroupRules, AutomaticPolicy::Origin::Flow);

  connect(&application, &AdsApplication::policyRefreshActivity, this, [this](bool active) {
    if (rulesForm)
      rulesForm->setPolicyRefreshActive(active);
  });
  connect(&application, &AdsApplication::savedPolicyUpdated, this, &FirewallRulesView::updateSavedPolicy);
  connect(&application, &AdsApplication::firewallUpdated, this, &FirewallRulesView::updateFirewall);
}

FirewallRulesView::~FirewallRulesView() { delete rulesForm.data(); }

void FirewallRulesView::show() {
  if (rulesForm) {
    rulesForm->raise();
    rulesForm->activateWindow();
    return;
  }
  auto *form =
      new RulesForm(&window, userRules, application.policyOperations(), &application.automaticPolicy(),
                    [this](policy::PolicyChange change, QObject &client, auto complete) {
                      return application.submitPolicyChange(std::move(change), client, std::move(complete));
                    });
  rulesForm = form;
  form->setPolicyRefreshActive(application.policyRefreshActive());
  form->setAttribute(Qt::WA_DeleteOnClose);
  form->setWindowFlags(
      ((form->windowFlags() | Qt::Window | Qt::CustomizeWindowHint) & ~Qt::WindowMaximizeButtonHint));
  form->setFixedSize(form->size());
  form->show();
  if (!application.policyRefreshActive())
    refreshVisibleRules();
}

void FirewallRulesView::updateSavedPolicy(const std::optional<PolicyOperations::SavedPolicy> &result) {
  if (!result || !result->loaded()) {
    savedPolicyNotice = result && result->issue ? policyPublicationMessage(*result->issue)
                                                : tr("Could not refresh the saved firewall policy.");
    window.statusBar()->showMessage(savedPolicyNotice);
    return;
  }
  userRules.clear();
  for (const auto &rule : result->rules)
    userRules.append(rule_table::project(rule));
  for (const auto &selector : result->inactive)
    userRules.append(rule_table::project(selector));
  if (rulesForm)
    rulesForm->reloadUserRules();
  if (result->issue) {
    savedPolicyNotice = policyPublicationMessage(*result->issue);
    if (result->status == PolicyOperations::Status::Pending)
      savedPolicyNotice += tr(" Synchronization is pending.");
    window.statusBar()->showMessage(savedPolicyNotice);
  } else if (window.statusBar()->currentMessage() == savedPolicyNotice) {
    window.statusBar()->clearMessage();
    savedPolicyNotice.clear();
  }
}

void FirewallRulesView::updateFirewall(const std::optional<PolicyOperations::FirewallView> &inspection,
                                       bool changed) {
  if (changed) {
    if (inspection && inspection->change == PolicyOperations::Status::Applied)
      window.statusBar()->clearMessage();
    else
      window.statusBar()->showMessage(tr("The kernel did not confirm the firewall state change."));
  }
  if (inspection)
    updateFirewallView(inspection->state, inspection->saved);
  else
    updateFirewallView(std::nullopt, std::nullopt);
}

void FirewallRulesView::updateFirewallView(std::optional<policy::FilterState> state,
                                           const std::optional<policy::AppliedPolicy> &saved) {
  firewallSnapshot = state;
  installedSavedRules = saved;
  if (!state) {
    firewallStatus->setText(tr("Firewall state unavailable"));
    ui->run_stop_action->setEnabled(false);
    refreshVisibleRules();
    return;
  }
  const auto &status = *state;
  filteringPaused = status.enabled;
  ui->run_stop_action->setText(filteringPaused ? tr("Pause") : tr("Continue"));
  ui->run_stop_action->setEnabled(status.configured && status.hooksActive);
  if (!status.configured)
    firewallStatus->setText(tr("Filtering disabled in module configuration"));
  else if (!status.hooksActive)
    firewallStatus->setText(tr("Firewall hooks inactive"));
  else if (!filteringPaused)
    firewallStatus->setText(tr("Filtering paused"));
  else if (!status.policyReady)
    firewallStatus->setText(tr("Waiting for saved policy"));
  else
    firewallStatus->setText(tr("Filtering enabled"));
  refreshVisibleRules();
}

void FirewallRulesView::refreshVisibleRules() {
  if (!rulesForm && ui->tableWidgetGenRules->rowCount() == 0 && ui->tableWidgetGroupRules->rowCount() == 0)
    return;
  const auto state = installedSavedRules ? firewallSnapshot : std::nullopt;
  policy::AppliedPolicy installed;
  const auto automatic = application.automaticPolicy().installedRules();
  if (state) {
    installed = *installedSavedRules;
    installed.insert(installed.end(), automatic.cbegin(), automatic.cend());
  }
  if (rulesForm)
    rulesForm->setFirewallView(installed, state);
  for (auto *table : {ui->tableWidgetGenRules, ui->tableWidgetGroupRules}) {
    for (int row = 0; row < table->rowCount(); ++row) {
      const auto id = table->item(row, 0)->data(Qt::UserRole).value<policy::RuleId>();
      const auto found = std::find_if(automatic.cbegin(), automatic.cend(),
                                      [&](const policy::AppliedRule &rule) { return rule.id == id; });
      if (found != automatic.cend()) {
        const auto status = rule_table::status(rule_table::project(*found), installed, state);
        for (int column = 0; column < table->columnCount(); ++column)
          table->item(row, column)->setToolTip(status);
      }
    }
  }
}

void FirewallRulesView::toggleFiltering() {
  if (application.setFiltering(!filteringPaused))
    ui->run_stop_action->setEnabled(false);
}
