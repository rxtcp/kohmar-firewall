/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_builder.h"

#include <algorithm>
#include <cmath>
#include <string_view>
#include <unordered_map>

namespace {
struct Distribution {
  std::unordered_map<unsigned, size_t> counts;
  size_t total = 0;

  void observe(unsigned symbol) {
    ++counts[symbol];
    ++total;
  }

  double probability(unsigned symbol) const {
    const auto found = counts.find(symbol);
    return found == counts.end() ? 0. : static_cast<double>(found->second) / static_cast<double>(total);
  }

  std::vector<double> smoothed(int alphabetSize, double floor) const {
    std::vector<double> result(static_cast<std::size_t>(alphabetSize), floor);
    const auto remaining = 1. - alphabetSize * floor;
    for (const auto &[symbol, count] : counts)
      result[symbol] += remaining * (static_cast<double>(count) / static_cast<double>(total));
    return result;
  }
};

bool improvesPrediction(const Distribution &current, const Distribution &suffix,
                        double minimum, double ratioThreshold) {
  for (const auto &[symbol, count] : current.counts) {
    const auto probability = static_cast<double>(count) / static_cast<double>(current.total);
    if (probability < minimum)
      continue;
    const auto previous = suffix.probability(symbol);
    if (previous == 0. || probability >= previous * ratioThreshold ||
        probability * ratioThreshold <= previous)
      return true;
  }
  return false;
}
}

PstBuilder::PstBuilder(int alphabetSize, unsigned firstSymbol)
    : alphabetSize(alphabetSize), firstSymbol(firstSymbol) {}

std::unique_ptr<PstNode> PstBuilder::build(const Samples &samples, double pMin, double alpha,
                                           double probabilityFloor, double ratioThreshold,
                                           int maximumDepth) const {
  if (alphabetSize < 1 || alphabetSize > 256 || firstSymbol > 256u - unsigned(alphabetSize) ||
      maximumDepth < 0 || !std::isfinite(pMin) || pMin < 0. || pMin > 1. || !std::isfinite(alpha) ||
      alpha < 0. || !std::isfinite(ratioThreshold) || ratioThreshold < 1. ||
      !std::isfinite(probabilityFloor) || probabilityFloor < 0. || alphabetSize * probabilityFloor > 1.)
    return nullptr;

  std::size_t longest = 0;
  for (std::size_t i = 0; i < samples.numOfSamples(); ++i)
    longest = std::max(longest, samples.getSample(i)->size());
  if (!longest)
    return nullptr;

  const auto depth = std::min(static_cast<std::size_t>(maximumDepth), longest - 1);
  using Contexts = std::unordered_map<std::string_view, Distribution>;
  std::vector<Contexts> contexts(depth + 1);
  std::vector<size_t> opportunities(depth + 1, 0);
  for (std::size_t i = 0; i < samples.numOfSamples(); ++i) {
    const auto record = *samples.getSample(i);
    size_t preceding = 0;
    for (size_t position = 0; position < record.size(); ++position) {
      const unsigned symbol = static_cast<unsigned char>(record[position]) - firstSymbol;
      if (symbol >= unsigned(alphabetSize)) {
        preceding = 0;
        continue;
      }
      for (size_t length = 0; length <= std::min(depth, preceding); ++length) {
        ++opportunities[length];
        contexts[length][record.substr(position - length, length)].observe(symbol);
      }
      ++preceding;
    }
  }

  const auto unconditional = contexts.front().find({});
  if (unconditional == contexts.front().end())
    return nullptr;
  const auto base = unconditional->second.smoothed(alphabetSize, probabilityFloor);
  auto root = std::make_unique<PstNode>("", base, firstSymbol);

  for (size_t length = 1; length <= depth; ++length) {
    for (const auto &[context, distribution] : contexts[length]) {
      // Both counts refer to contexts with a recorded successor.
      if (static_cast<double>(distribution.total) / static_cast<double>(opportunities[length]) < pMin)
        continue;
      const auto &suffix = contexts[length - 1].at(context.substr(1));
      if (!improvesPrediction(distribution, suffix, (1. + alpha) * probabilityFloor, ratioThreshold))
        continue;

      auto *parent = root->get(context);
      for (size_t size = parent->getString().size() + 1; size <= length; ++size) {
        const auto label = context.substr(length - size);
        const auto probabilities = contexts[size].at(label).smoothed(alphabetSize, probabilityFloor);
        parent->insert(label.front(), probabilities);
        parent = parent->get(label.front());
      }
    }
  }
  return root;
}
