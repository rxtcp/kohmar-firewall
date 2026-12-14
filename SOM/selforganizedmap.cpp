/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 */
#include "selforganizedmap.h"

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <limits>
#include <random>
#include <stdexcept>
#include <utility>

SelfOrganizedMap::SelfOrganizedMap(int rows, int columns, int dimension, int iterations,
                                   double radius, double lambda, double learningRate,
                                   const QVector<double> &scales)
    : rows(rows), columns(columns), dimension(dimension), iterations(iterations), radius(radius),
      lambda(lambda), learningRate(learningRate) {
  if (rows < 1 || columns < 1 || rows > std::numeric_limits<int>::max() / columns ||
      dimension < 1 || dimension > 1024 || iterations < 1 ||
      !std::isfinite(radius) || radius < 0. || !std::isfinite(lambda) || lambda <= 0. ||
      !std::isfinite(learningRate) || learningRate <= 0. || learningRate > 1.)
    throw std::invalid_argument("Invalid SOM dimensions or training parameters");

  this->scales.fill(1., dimension);
  if (!scales.isEmpty()) {
    if (scales.size() != dimension || std::any_of(scales.cbegin(), scales.cend(), [](double scale) {
          return !std::isfinite(scale) || scale <= 0.;
        }))
      throw std::invalid_argument("Invalid SOM feature scales");
    this->scales = scales;
  }

  network.reserve(static_cast<std::size_t>(rows) * static_cast<std::size_t>(columns));
  // Map initialization must not depend on recognition or file reads elsewhere.
  std::mt19937 generator(initializationSeed);
  for (int i = 0; i < rows * columns; ++i) {
    auto neuron = std::make_unique<SomCell>(dimension, false);
    for (int feature = 0; feature < dimension; ++feature)
      neuron->setCoefficient(feature, double(generator()) / generator.max());
    network.push_back(std::move(neuron));
  }
}

QByteArray SelfOrganizedMap::sampleKey(const SomTrainingSample &sample) const {
  QByteArray key;
  for (int i = 0; i < dimension; ++i) {
    key += QByteArray::number(sample.coefficient(i), 'g', std::numeric_limits<double>::max_digits10);
    key += ' ';
  }
  return key;
}

bool SelfOrganizedMap::learn(const QList<SomTrainingSample> &samples, const std::atomic_bool *stopping) {
  // The estimate bounds one distance pass over the map per record and iteration.
  constexpr std::int64_t maximumTrainingWork = 24'000'000'000;
  if (samples.size() > maximumTrainingWork / rows / columns / dimension / iterations)
    return false;
  std::vector<const SomTrainingSample *> ordered;
  ordered.reserve(static_cast<std::size_t>(samples.size()));
  for (const auto &sample : samples) {
    if (stopping && stopping->load())
      return false;
    if (sample.getDimension() != dimension || !sample.isValid())
      continue;
    knownLabels.insert(sampleKey(sample), sample.getAnomaly());
    ordered.push_back(&sample);
  }
  std::sort(ordered.begin(), ordered.end(), [this](const SomTrainingSample *a, const SomTrainingSample *b) {
    for (int feature = 0; feature < dimension; ++feature) {
      if (a->coefficient(feature) != b->coefficient(feature))
        return a->coefficient(feature) < b->coefficient(feature);
    }
    return a->getAnomaly() < b->getAnomaly();
  });

  for (int iter = 0; iter < iterations; ++iter) {
    const double progress = iterations > 1 ? double(iter) / (iterations - 1) : 0.;
    const double rate = learningRate * std::pow(.25, progress);
    const double neighborhood = radius > 1. ? radius * std::pow(1. / radius, progress) : radius;
    for (const auto *sample : ordered) {
      if (stopping && stopping->load())
        return false;
      const auto winner = recognize(*sample);
      if (!winner)
        continue;
      for (int i = 0; i < rows * columns; ++i) {
        const double distance = distanceBetweenCells(winner->index, i);
        if (distance > neighborhood)
          continue;
        auto &neuron = *network[static_cast<std::size_t>(i)];
        const double spread = distance / lambda;
        const double amount = rate * std::exp(-spread * spread);
        neuron.setAnomaly(std::clamp(std::lerp(neuron.getAnomaly(), sample->getAnomaly(), amount), 0., 100.));
        for (int j = 0; j < dimension; ++j)
          neuron.setCoefficient(j, std::lerp(neuron.coefficient(j), sample->coefficient(j), amount));
      }
    }
  }
  return true;
}

std::optional<SelfOrganizedMap::Match> SelfOrganizedMap::recognize(const SomTrainingSample &sample) const {
  if (sample.getDimension() != dimension || !sample.isValid())
    return std::nullopt;
  std::optional<Match> winner;
  double best = std::numeric_limits<double>::infinity();
  for (std::size_t i = 0; i < network.size(); ++i) {
    const auto current = distance(sample, *network[i]);
    if (current < best) {
      best = current;
      // The constructor bounds rows * columns to int.
      winner = Match{static_cast<int>(i), current};
    }
  }
  return winner;
}

std::optional<SelfOrganizedMap::Assessment> SelfOrganizedMap::score(const SomTrainingSample &sample) const {
  return recognize(sample).transform([this, &sample](const Match &winner) {
    const auto found = knownLabels.constFind(sampleKey(sample));
    if (found != knownLabels.cend())
      return Assessment{winner, *found};
    const auto scaled = winner.distance / 1.25;
    const auto label = network[static_cast<std::size_t>(winner.index)]->getAnomaly();
    return Assessment{winner, 100. - (100. - label) * std::exp(-scaled * scaled)};
  });
}

double SelfOrganizedMap::distance(const SomTrainingSample &sample, const SomCell &neuron) const {
  double sum = 0.;
  for (int i = 0; i < dimension; ++i) {
    const auto delta = (sample.coefficient(i) - neuron.coefficient(i)) / scales[i];
    sum += delta * delta;
  }
  return std::sqrt(sum);
}

double SelfOrganizedMap::distanceBetweenCells(int a, int b) const {
  return std::hypot(a / columns - b / columns, a % columns - b % columns);
}

const SomCell *SelfOrganizedMap::cell(int row, int column) const {
  if (row < 0 || row >= rows || column < 0 || column >= columns)
    return nullptr;
  return network[static_cast<std::size_t>(row * columns + column)].get();
}

SomCell *SelfOrganizedMap::editCell(int row, int column) {
  // The checked lookup refers to a cell owned by this mutable map.
  return const_cast<SomCell *>(std::as_const(*this).cell(row, column));
}

QVector<double> SelfOrganizedMap::flowScales(int dimension, int referenceWindow) {
  if (dimension != 8 && dimension != 9)
    return {};
  const double count = std::max(1, referenceWindow);
  QVector<double> result{2000., count, 100., 100., count, 100., count, count};
  if (dimension == 9)
    result.append(1000.);
  return result;
}
