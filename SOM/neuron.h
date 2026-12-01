/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef NEURON_H
#define NEURON_H

#include <QObject>
#include <memory>

class Neuron : public QObject {
  Q_OBJECT

private:
  int dimension;
  std::unique_ptr<double[]> koeffs;
  double anomaly;

public:
  explicit Neuron(int _dimension, QObject *parent = 0);
  bool setKoeffs(const double *values, size_t count);
  // Legacy pointer callers supply an array of getDimension() elements.
  bool setKoeffs(double *values) { return setKoeffs(values, dimension); }
  bool setKoeff(int index, double value);
  int getDimension() const;
  double *getKoeffs();
  double getKoeff(int index) const;
  void setAnomaly(double _anomaly);
  double getAnomaly() const;

signals:

public slots:
};

#endif // NEURON_H
