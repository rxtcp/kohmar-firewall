/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "policy_cli.h"
#include "../Common/ads_paths.h"
#include "../Runtime/compose.h"

#include <QCoreApplication>
#include <QDebug>
#include <cstdlib>
#include <cstring>

namespace {
int loadPolicy(int argc, char **argv, bool validateOnly) {
  QCoreApplication app(argc, argv);
  QCoreApplication::setApplicationName("ADS");
  if (argc > 3 || (validateOnly && argc != 3)) {
    qCritical("Usage: ADS --load-policy [database] or ADS --check-policy database");
    return EXIT_FAILURE;
  }
  const auto path = argc == 3 ? QString::fromLocal8Bit(argv[2]) : AdsPaths::defaultDatabase();
  if (validateOnly)
    return validatePolicyFile(path, true) ? EXIT_SUCCESS : EXIT_FAILURE;

  using BootStatus = PolicyOperations::BootStatus;
  switch (loadPolicyAtStartup(path)) {
  case BootStatus::Applied:
    return EXIT_SUCCESS;
  case BootStatus::LockFailed:
    qCritical("Cannot lock the saved firewall policy.");
    break;
  case BootStatus::Rejected:
  case BootStatus::Pending:
    qCritical("The kernel did not confirm the saved firewall policy.");
    break;
  case BootStatus::InvalidDatabase:
    break;
  }
  return EXIT_FAILURE;
}
} // namespace

std::optional<int> runPolicyCommand(int argc, char **argv) {
  if (argc > 1 && std::strcmp(argv[1], "--load-policy") == 0)
    return loadPolicy(argc, argv, false);
  if (argc > 1 && std::strcmp(argv[1], "--check-policy") == 0)
    return loadPolicy(argc, argv, true);
  return std::nullopt;
}
