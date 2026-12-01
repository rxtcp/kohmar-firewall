/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 */
#ifndef SELFORGANIZEDMAP_H
#define SELFORGANIZEDMAP_H

#include "samplesom.h"
#include <QHash>
#include <QVector>
#include <memory>
#include <vector>

class QSettings;

struct SomTrainingParameters {
  int somIterations = 150;
  int somRadius = 4;
  double somRate = .1;

  static SomTrainingParameters fromSettings(const QSettings &settings);
};

class SelfOrganizedMap {
public:
  explicit SelfOrganizedMap(int rows, int columns, int dimension, int iterations = 100,
                            double radius = 2., double lambda = 2., double learningRate = .1,
                            const QVector<double> &scales = {});
  void learn(QList<SampleSom *> *samples);
  int recognize(const SampleSom *sample, double *distanceToWinner = nullptr) const;
  double score(const SampleSom *sample, int *winner = nullptr) const;
  Neuron *getNeuron(int row, int column) const;
  int getN() const { return rows; }
  int getM() const { return columns; }

  static QVector<double> flowScales(int dimension, int referenceWindow);

private:
  double distance(const SampleSom &sample, const Neuron &neuron) const;
  double distanceNeurons(int a, int b) const;
  QByteArray sampleKey(const SampleSom &sample) const;

  int rows;
  int columns;
  int dimension;
  int iterations;
  double radius;
  double lambda;
  double learningRate;
  std::vector<std::unique_ptr<Neuron>> network;
  QVector<double> scales;
  QHash<QByteArray, double> knownLabels;
};

#endif // SELFORGANIZEDMAP_H
