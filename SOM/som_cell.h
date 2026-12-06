/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef NEURON_H
#define NEURON_H

#include <memory>

class SomCell {

private:
  int dimension;
  std::unique_ptr<double[]> koeffs;
  double anomaly;

public:
  explicit SomCell(int dimension, bool randomize = true);
  bool setCoefficients(const double *values, size_t count);
  // Legacy pointer callers supply an array of getDimension() elements.
  bool setCoefficients(double *values) { return setCoefficients(values, dimension); }
  bool setCoefficient(int index, double value);
  int getDimension() const;
  double *coefficientData();
  double coefficient(int index) const;
  void setAnomaly(double _anomaly);
  double getAnomaly() const;
};

#endif // NEURON_H
