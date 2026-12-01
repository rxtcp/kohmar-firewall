/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "neuron.h"

#include <algorithm>
#include <cstdlib>

Neuron::Neuron(int _dimension, bool randomize) {
  dimension = _dimension;
  koeffs.reset(new double[dimension]);
  anomaly = 0;

  for (int i = 0; i < dimension; i++)
    koeffs[i] = randomize ? double(std::rand()) / RAND_MAX : 0.;
}

bool Neuron::setKoeff(int index, double value) {
  bool res = true;

  if (index >= 0 && index < dimension)
    koeffs[index] = value;
  else
    res = false;

  return res;
}

bool Neuron::setKoeffs(const double *values, size_t count) {
  if (!values || count != static_cast<size_t>(dimension)) return false;
  std::copy_n(values, count, koeffs.get());
  return true;
}

int Neuron::getDimension() const { return dimension; }

double *Neuron::getKoeffs() { return koeffs.get(); }

double Neuron::getKoeff(int index) const {
  if (index >= 0 && index < dimension) {
    return koeffs[index];
  } else
    return 0;
}

void Neuron::setAnomaly(double _anomaly) { anomaly = _anomaly; }

double Neuron::getAnomaly() const { return anomaly; }
