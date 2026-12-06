/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "som_cell.h"

#include <algorithm>
#include <cstdlib>

SomCell::SomCell(int _dimension, bool randomize) {
  dimension = _dimension;
  koeffs.reset(new double[dimension]);
  anomaly = 0;

  for (int i = 0; i < dimension; i++)
    koeffs[i] = randomize ? double(std::rand()) / RAND_MAX : 0.;
}

bool SomCell::setCoefficient(int index, double value) {
  bool res = true;

  if (index >= 0 && index < dimension)
    koeffs[index] = value;
  else
    res = false;

  return res;
}

bool SomCell::setCoefficients(const double *values, size_t count) {
  if (!values || count != static_cast<size_t>(dimension))
    return false;
  std::copy_n(values, count, koeffs.get());
  return true;
}

int SomCell::getDimension() const { return dimension; }

double *SomCell::coefficientData() { return koeffs.get(); }

double SomCell::coefficient(int index) const {
  if (index >= 0 && index < dimension) {
    return koeffs[index];
  } else
    return 0;
}

void SomCell::setAnomaly(double _anomaly) { anomaly = _anomaly; }

double SomCell::getAnomaly() const { return anomaly; }
