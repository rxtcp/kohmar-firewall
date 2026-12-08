/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef NEURON_H
#define NEURON_H

#ifndef Q_MOC_RUN
#include <span>
#endif
#include <vector>

class SomCell {

private:
  std::vector<double> coefficients;
  double anomaly = 0.;

public:
  explicit SomCell(int dimension, bool randomize = true);
  bool setCoefficients(std::span<const double> values);
  bool setCoefficient(int index, double value);
  int getDimension() const;
  double coefficient(int index) const;
  void setAnomaly(double _anomaly);
  double getAnomaly() const;
};

#endif // NEURON_H
