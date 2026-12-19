#include "policy_cli.h"

#include <cstdlib>
#include <iostream>

int main(int argc, char **argv) {
  if (const auto status = runPolicyCommand(argc, argv))
    return *status;
  std::cerr
      << "Usage: ADS --load-policy [database] | --check-policy database | --initialize-policy database\n";
  return EXIT_FAILURE;
}
