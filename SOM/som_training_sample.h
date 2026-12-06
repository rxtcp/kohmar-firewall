/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef ADS_SOM_TRAINING_SAMPLE_H
#define ADS_SOM_TRAINING_SAMPLE_H

#include <cstddef>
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
  bool setCoefficients(const double *values, std::size_t count);
  bool isValid() const;
  bool isValidFlow(int referenceWindow = 0) const;

private:
  std::vector<double> coefficients;
  double anomaly = 0.;
};

#endif
