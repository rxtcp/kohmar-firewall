/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADS_SOM_TRAINING_SAMPLE_H
#define ADS_SOM_TRAINING_SAMPLE_H

#include <cstddef>
#ifndef Q_MOC_RUN
#include <span>
#endif
#include <vector>

class SomTrainingSample {
public:
  static constexpr int maximumWindow = 300;
  static constexpr int maximumTrainingRecords = 16000;
  explicit SomTrainingSample(int dimension);

  int getDimension() const { return static_cast<int>(coefficients.size()); }
  double getAnomaly() const { return anomaly; }
  void setAnomaly(double value) { anomaly = value; }
  double coefficient(int index) const;
  bool setCoefficient(int index, double value);
  bool setCoefficients(std::span<const double> values);
  std::span<const double> weights() const { return coefficients; }
  bool isValid() const;
  bool isValidFlow(int referenceWindow = 0) const;

private:
  std::vector<double> coefficients;
  double anomaly = 0.;
};

#endif
