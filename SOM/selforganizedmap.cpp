/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 */
#include "selforganizedmap.h"

#include <QSettings>
#include <algorithm>
#include <cmath>
#include <limits>
#include <random>
#include <stdexcept>

SomTrainingParameters SomTrainingParameters::fromSettings(const QSettings &settings) {
  SomTrainingParameters values;
  bool ok;
  const int iterations = settings.value("som_iterations").toInt(&ok);
  if (ok && iterations >= 20 && iterations <= 1000)
    values.somIterations = iterations;
  const int radius = settings.value("som_radius").toInt(&ok);
  if (ok && radius >= 1 && radius <= 99)
    values.somRadius = radius;
  const double rate = settings.value("som_rate").toDouble(&ok);
  if (ok && rate >= .01 && rate <= 1.)
    values.somRate = rate;
  return values;
}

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

  network.reserve(rows * columns);
  // Map initialization must not depend on recognition or file reads elsewhere.
  std::mt19937 generator(1729);
  for (int i = 0; i < rows * columns; ++i) {
    auto neuron = std::make_unique<Neuron>(dimension, false);
    for (int feature = 0; feature < dimension; ++feature)
      neuron->setKoeff(feature, double(generator()) / generator.max());
    network.push_back(std::move(neuron));
  }
}

QByteArray SelfOrganizedMap::sampleKey(const SampleSom &sample) const {
  QByteArray key;
  for (int i = 0; i < dimension; ++i) {
    key += QByteArray::number(sample.getKoeff(i), 'g', std::numeric_limits<double>::max_digits10);
    key += ' ';
  }
  return key;
}

void SelfOrganizedMap::learn(QList<SampleSom *> *samples) {
  if (!samples)
    return;
  std::vector<const SampleSom *> ordered;
  ordered.reserve(samples->size());
  for (const auto *sample : *samples) {
    if (!sample || sample->getDimension() != dimension || !sample->isValid())
      continue;
    knownLabels.insert(sampleKey(*sample), sample->getAnomaly());
    ordered.push_back(sample);
  }
  std::sort(ordered.begin(), ordered.end(), [this](const SampleSom *a, const SampleSom *b) {
    for (int feature = 0; feature < dimension; ++feature) {
      if (a->getKoeff(feature) != b->getKoeff(feature))
        return a->getKoeff(feature) < b->getKoeff(feature);
    }
    return a->getAnomaly() < b->getAnomaly();
  });

  for (int iter = 0; iter < iterations; ++iter) {
    const double progress = iterations > 1 ? double(iter) / (iterations - 1) : 0.;
    const double rate = learningRate * std::pow(.25, progress);
    const double neighborhood = radius > 1. ? radius * std::pow(1. / radius, progress) : radius;
    for (const auto *sample : ordered) {
      const int winner = recognize(sample);
      if (winner < 0)
        continue;
      for (int i = 0; i < rows * columns; ++i) {
        const double distance = distanceNeurons(winner, i);
        if (distance > neighborhood)
          continue;
        auto &neuron = *network[i];
        const double spread = distance / lambda;
        const double amount = rate * std::exp(-spread * spread);
        neuron.setAnomaly(std::clamp(std::lerp(neuron.getAnomaly(), sample->getAnomaly(), amount), 0., 100.));
        for (int j = 0; j < dimension; ++j)
          neuron.setKoeff(j, std::lerp(neuron.getKoeff(j), sample->getKoeff(j), amount));
      }
    }
  }
}

int SelfOrganizedMap::recognize(const SampleSom *sample, double *distanceToWinner) const {
  int winner = -1;
  double best = std::numeric_limits<double>::infinity();
  if (sample && sample->getDimension() == dimension && sample->isValid()) {
    for (int i = 0; i < rows * columns; ++i) {
      const auto current = distance(*sample, *network[i]);
      if (current < best) {
        best = current;
        winner = i;
      }
    }
  }
  if (distanceToWinner)
    *distanceToWinner = best;
  return winner;
}

double SelfOrganizedMap::score(const SampleSom *sample, int *winningIndex) const {
  double deviation;
  const int winner = recognize(sample, &deviation);
  if (winningIndex)
    *winningIndex = winner;
  if (winner < 0)
    return std::numeric_limits<double>::quiet_NaN();

  const auto found = knownLabels.constFind(sampleKey(*sample));
  if (found != knownLabels.cend())
    return *found;
  const auto scaled = deviation / 1.25;
  return 100. - (100. - network[winner]->getAnomaly()) * std::exp(-scaled * scaled);
}

double SelfOrganizedMap::distance(const SampleSom &sample, const Neuron &neuron) const {
  double sum = 0.;
  for (int i = 0; i < dimension; ++i) {
    const auto delta = (sample.getKoeff(i) - neuron.getKoeff(i)) / scales[i];
    sum += delta * delta;
  }
  return std::sqrt(sum);
}

double SelfOrganizedMap::distanceNeurons(int a, int b) const {
  return std::hypot(a / columns - b / columns, a % columns - b % columns);
}

Neuron *SelfOrganizedMap::getNeuron(int row, int column) const {
  if (row < 0 || row >= rows || column < 0 || column >= columns)
    return nullptr;
  return network[row * columns + column].get();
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
