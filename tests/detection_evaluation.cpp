#include "PST/pst_predictor.h"
#include "SOM/selforganizedmap.h"

#include <QCryptographicHash>

#include <algorithm>
#include <array>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <map>
#include <random>
#include <sstream>

namespace {
constexpr int seed = 1729;
constexpr int windowPackets = 20;
constexpr int windowsPerSession = 4;
constexpr int anomalousWindow = 2;
constexpr double windowSeconds = 2.;
constexpr int sessionsPerGroup = 24;
constexpr std::array<double, 9> thresholds{10., 20., 30., 40., 50., 60., 70., 80., 90.};

struct Observation {
    int session;
    int window;
    bool anomalous;
    std::string states;
    SomTrainingSample flow;
};

std::vector<Observation> generate(int group) {
    std::mt19937 random(seed + group);
    std::vector<Observation> observations;
    for (int session = 0; session < sessionsPerGroup; ++session) {
        for (int window = 0; window < windowsPerSession; ++window) {
            const bool anomalous = session % 3 == 0 && window >= anomalousWindow;
            const bool shifted = group == 3;
            const bool atypicalStates = anomalous != (shifted && session % 5 == 0);
            std::string states = atypicalStates ? "123777" : (session % 2 == 0 ? "121221" : "121212");
            const auto length = 180. + (shifted ? 100. : 0.) + (anomalous ? 170. : 0.) + random() % 160;
            const double features[]{
                length, anomalous ? 7. : 1., 0., anomalous ? 50. : 10., anomalous ? 3. : 1., 40.,
                2.,     shifted ? 3. : 1.};
            SomTrainingSample flow(8);
            flow.setCoefficients(features);
            flow.setAnomaly(anomalous ? 100. : 0.);
            observations.push_back(
                {group * sessionsPerGroup + session, window, anomalous, std::move(states), std::move(flow)});
        }
    }
    return observations;
}

QByteArray fingerprint(const std::array<std::vector<Observation>, 4> &groups) {
    std::ostringstream bytes;
    bytes << std::setprecision(17);
    for (const auto &group : groups) {
        for (const auto &record : group) {
            bytes << record.session << ',' << record.window << ',' << record.anomalous << ','
                  << record.states;
            for (int i = 0; i < record.flow.getDimension(); ++i)
                bytes << ',' << record.flow.coefficient(i);
            bytes << '\n';
        }
    }
    return QCryptographicHash::hash(QByteArray::fromStdString(bytes.str()), QCryptographicHash::Sha256)
        .toHex();
}

struct Metrics {
    int truePositives = 0;
    int falsePositives = 0;
    int positives = 0;
    int proposedRules = 0;
    double meanDelay = 0.;
    double hours = 0.;

    double precision() const {
        const int predicted = truePositives + falsePositives;
        return predicted ? double(truePositives) / predicted : 0.;
    }
    double recall() const { return positives ? double(truePositives) / positives : 0.; }
    double f1() const {
        const auto denominator = precision() + recall();
        return denominator > 0. ? 2 * precision() * recall() / denominator : 0.;
    }
};

Metrics evaluate(const std::vector<Observation> &rows, const std::vector<double> &scores, double threshold) {
    Metrics result;
    result.hours = rows.size() * windowSeconds / 3600.;
    std::map<int, int> firstAlert;
    std::map<int, int> firstDetection;
    for (std::size_t i = 0; i < rows.size(); ++i) {
        const auto &row = rows[i];
        result.positives += row.anomalous;
        if (scores[i] < threshold)
            continue;
        firstAlert.try_emplace(row.session, row.window);
        if (row.anomalous) {
            ++result.truePositives;
            firstDetection.try_emplace(row.session, row.window);
        } else {
            ++result.falsePositives;
        }
    }
    result.proposedRules = int(firstAlert.size());
    for (const auto &[session, first] : firstDetection) {
        (void)session;
        result.meanDelay += (first - anomalousWindow + 1) * windowSeconds;
    }
    if (!firstDetection.empty())
        result.meanDelay /= firstDetection.size();
    return result;
}
} // namespace

int main() {
    const std::array groups{generate(0), generate(1), generate(2), generate(3)};
    Samples trainingStates;
    QList<SomTrainingSample> trainingFlows;
    for (const auto &row : groups.front()) {
        if (!row.anomalous)
            trainingStates.add(row.states.c_str());
        trainingFlows.append(row.flow);
    }
    PstPredictor pst;
    pst.init(64, .0001, 0., .0001, 1.05, 6, 2., '0');
    pst.learn(trainingStates);
    SelfOrganizedMap som(15, 15, 8, 150, 4., 1., .1, SelfOrganizedMap::flowScales(8, windowPackets));
    if (!pst.root || !som.learn(trainingFlows))
        return 1;
    std::cout << "seed=" << seed << " feature_schema=legacy-8 window_packets=" << windowPackets
              << " sha256=" << fingerprint(groups).constData() << '\n';
    std::cout << "model,profile,threshold,selected,precision,recall,false_alerts_per_hour,"
                 "mean_detection_delay_seconds,proposed_rules\n"
              << std::fixed << std::setprecision(6);
    for (int model = 0; model < 3; ++model) {
        const auto score = [&](const Observation &row) {
            if (model == 0)
                return pst.scoreWindow(row.states, 3, .0001).value_or(0.);
            if (model == 1)
                return som.score(row.flow).value().anomaly;
            return std::clamp(std::abs(row.flow.coefficient(0) - 260.) / 4., 0., 100.);
        };
        const auto scores = [&](int group) {
            std::vector<double> predictions;
            for (const auto &row : groups[group])
                predictions.push_back(score(row));
            return predictions;
        };
        const auto calibration = scores(1);
        const auto selected = *std::max_element(thresholds.cbegin(), thresholds.cend(), [&](auto a, auto b) {
            return evaluate(groups[1], calibration, a).f1() < evaluate(groups[1], calibration, b).f1();
        });
        for (int group : {2, 3}) {
            const auto predictions = scores(group);
            for (const auto threshold : thresholds) {
                const auto report = evaluate(groups[group], predictions, threshold);
                std::cout << (model == 0   ? "PST"
                              : model == 1 ? "SOM"
                                           : "packet_length")
                          << ',' << (group == 2 ? "evaluation" : "shifted") << ',' << threshold << ','
                          << (threshold == selected) << ',' << report.precision() << ',' << report.recall()
                          << ',' << report.falsePositives / report.hours << ',' << report.meanDelay << ','
                          << report.proposedRules << '\n';
            }
        }
    }
}
