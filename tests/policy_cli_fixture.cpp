#include "netlink_fixture.h"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <string_view>

extern "C" int __real_main(int argc, char **argv);

extern "C" int __wrap_main(int argc, char **argv) {
    NetlinkFixture fixture;
    if (const char *mode = std::getenv("KOHMAR_POLICY_FIXTURE")) {
        const std::string_view scenario(mode);
        fixture.acknowledgement = scenario != "reject";
        fixture.discardReplacement = scenario == "pending";
        fixture.lostReplies = scenario == "lost" || fixture.discardReplacement ? 2 : 0;
    }
    const int result = __real_main(argc, argv);
    const auto commands = fixture.sentCommands();
    const auto replacements = std::count_if(commands.cbegin(), commands.cend(), [](const auto &command) {
        return command.action == REPLACE_SAVED_RULES_COMMAND;
    });
    std::cout << "snapshots " << replacements << "\nrules";
    for (const auto &rule : fixture.savedRules)
        std::cout << ' ' << rule.id_rule;
    std::cout << '\n';
    return result;
}
