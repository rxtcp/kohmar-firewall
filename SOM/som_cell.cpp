/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "som_cell.h"

#include <algorithm>
#include <cstdlib>

SomCell::SomCell(int dimension, bool randomize)
    : coefficients(static_cast<std::size_t>(std::max(0, dimension))) {
  if (randomize)
    for (auto &value : coefficients)
      value = double(std::rand()) / RAND_MAX;
}

bool SomCell::setCoefficient(int index, double value) {
  bool res = true;

  if (index >= 0 && index < getDimension())
    coefficients[static_cast<std::size_t>(index)] = value;
  else
    res = false;

  return res;
}

bool SomCell::setCoefficients(std::span<const double> values) {
  if (values.empty() || values.size() != coefficients.size())
    return false;
  std::ranges::copy(values, coefficients.begin());
  return true;
}

int SomCell::getDimension() const { return static_cast<int>(coefficients.size()); }

double SomCell::coefficient(int index) const {
  if (index >= 0 && index < getDimension()) {
    return coefficients[static_cast<std::size_t>(index)];
  } else
    return 0;
}

void SomCell::setAnomaly(double _anomaly) { anomaly = _anomaly; }

double SomCell::getAnomaly() const { return anomaly; }
