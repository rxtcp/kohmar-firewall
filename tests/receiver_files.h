#ifndef TESTS_RECEIVER_FILES_H
#define TESTS_RECEIVER_FILES_H

#include "temporary_files.h"

#include <optional>
#include <utility>

// Reuse the same observation variable when a test asserts a sequence of results.
template <typename Observation>
bool assignObservation(std::optional<Observation> next, Observation &observation) {
    if (!next)
        return false;
    observation = std::move(*next);
    return true;
}

inline bool writeReceiverFiles(const QByteArray &settings) {
    const QStringList predictors = {"http", "ftp", "https", "ssh", "telnet", "common"};
    for (const QString &name : predictors) {
        if (!writeFile(name + ".samples", "12121212\n21212121\n"))
            return false;
    }
    return writeFile("flow.samples", "8\n25 0 0 0 0 0 0 0 0\n")
           && writeFile("ads.settings", settings);
}

inline const QByteArray receiverSettings =
    "tcp_anomaly_depth=3\n"
    "tcp_anomaly_limit=40\n"
    "tcp_generate_rules=false\n"
    "tcp_drop_ports=2\n"
    "flow_packs_max_count=20\n"
    "flow_min_count_packs_in_conn=0\n"
    "flow_anomaly_limit=21\n"
    "flow_generate_rules=false\n";

#endif
