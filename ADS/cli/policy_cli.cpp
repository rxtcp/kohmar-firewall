/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "policy_cli.h"
#include "../messages/policy_message.h"
#include "../../Runtime/data/ads_paths.h"
#include "../../Runtime/compose.h"

#include <QCoreApplication>
#include <QDebug>
#include <cstdlib>
#include <cstring>

namespace {
enum class PolicyCommand { Load, Check, Initialize };

int runPolicy(int argc, char **argv, PolicyCommand command) {
  QCoreApplication app(argc, argv);
  QCoreApplication::setApplicationName("ADS");
  if (argc > 3 || (command != PolicyCommand::Load && argc != 3)) {
    qCritical("Usage: ADS --load-policy [database], ADS --check-policy database or ADS --initialize-policy "
              "database");
    return EXIT_FAILURE;
  }
  const auto path = argc == 3 ? QString::fromLocal8Bit(argv[2]) : AdsPaths{}.defaultDatabase();
  if (command == PolicyCommand::Initialize)
    return initializePolicyFile(path) ? EXIT_SUCCESS : EXIT_FAILURE;
  if (command == PolicyCommand::Check)
    return validatePolicyFile(path, true) ? EXIT_SUCCESS : EXIT_FAILURE;

  using BootStatus = PolicyOperations::BootStatus;
  const auto result = loadPolicyAtStartup(path);
  switch (result.status) {
  case BootStatus::Applied:
    return EXIT_SUCCESS;
  case BootStatus::LockFailed:
    qCritical("Cannot lock the saved firewall policy.");
    break;
  case BootStatus::Rejected:
    qCritical("The kernel did not confirm the saved firewall policy.");
    break;
  case BootStatus::InvalidDatabase:
    break;
  case BootStatus::Pending:
    qCritical("The kernel did not confirm the saved firewall policy.");
    qCritical("Saved firewall policy is awaiting synchronization.");
    break;
  }
  if (result.issue)
    qCritical().noquote() << policyPublicationMessage(*result.issue);
  if (result.issue && result.issue->systemError)
    qCritical("Netlink error %d.", result.issue->systemError);
  return EXIT_FAILURE;
}
} // namespace

std::optional<int> runPolicyCommand(int argc, char **argv) {
  if (argc > 1 && std::strcmp(argv[1], "--load-policy") == 0)
    return runPolicy(argc, argv, PolicyCommand::Load);
  if (argc > 1 && std::strcmp(argv[1], "--check-policy") == 0)
    return runPolicy(argc, argv, PolicyCommand::Check);
  if (argc > 1 && std::strcmp(argv[1], "--initialize-policy") == 0)
    return runPolicy(argc, argv, PolicyCommand::Initialize);
  return std::nullopt;
}
