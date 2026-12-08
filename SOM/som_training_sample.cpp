/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "som_training_sample.h"

#include <algorithm>
#include <cmath>

SomTrainingSample::SomTrainingSample(int dimension)
    : coefficients(static_cast<std::size_t>(std::max(dimension, 0))) {}

double SomTrainingSample::coefficient(int index) const {
  return index >= 0 && index < getDimension() ? coefficients[static_cast<std::size_t>(index)] : 0.;
}

bool SomTrainingSample::setCoefficient(int index, double value) {
  if (index < 0 || index >= getDimension())
    return false;
  coefficients[static_cast<std::size_t>(index)] = value;
  return true;
}

bool SomTrainingSample::setCoefficients(std::span<const double> values) {
  if (values.empty() || values.size() != coefficients.size())
    return false;
  std::ranges::copy(values, coefficients.begin());
  return true;
}

bool SomTrainingSample::isValid() const {
  const int dimension = getDimension();
  if (dimension < 1 || dimension > 1024 || !std::isfinite(getAnomaly()) || getAnomaly() < 0. ||
      getAnomaly() > 100.)
    return false;
  for (int i = 0; i < dimension; ++i)
    if (!std::isfinite(coefficient(i)))
      return false;
  return true;
}

bool SomTrainingSample::isValidFlow(int referenceWindow) const {
  const int dimension = getDimension();
  if ((dimension != 8 && dimension != 9) || !isValid())
    return false;
  for (int i = 0; i < dimension; ++i)
    if (coefficient(i) < 0.)
      return false;

  constexpr double rounding = .000001;
  const auto count = referenceWindow > 0 ? referenceWindow : maximumWindow;
  // Eight-feature recordings can include the length of a legacy aggregate.
  return (dimension == 8 || coefficient(0) <= 65535.) && coefficient(1) <= maximumWindow &&
         coefficient(2) <= 100. && coefficient(3) <= 100. && coefficient(5) <= 100. &&
         coefficient(2) + coefficient(5) <= 100. + rounding && coefficient(4) <= count + rounding &&
         coefficient(6) + coefficient(7) <= count + rounding;
}
