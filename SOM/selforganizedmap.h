/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 */
#ifndef SELFORGANIZEDMAP_H
#define SELFORGANIZEDMAP_H

#include "som_training_sample.h"
#include "som_cell.h"
#include <atomic>
#include <QList>
#include <QHash>
#include <QVector>
#include <memory>
#include <optional>
#include <vector>

class SelfOrganizedMap {
public:
  static constexpr int initializationSeed = 1729;
  explicit SelfOrganizedMap(int rows, int columns, int dimension, int iterations = 100,
                            double radius = 2., double lambda = 2., double learningRate = .1,
                            const QVector<double> &scales = {});
  bool learn(const QList<SomTrainingSample> &samples, const std::atomic_bool *stopping = nullptr);
  struct Match {
    int index;
    double distance;
  };
  struct Assessment {
    Match match;
    double anomaly;
  };

  std::optional<Match> recognize(const SomTrainingSample &sample) const;
  std::optional<Assessment> score(const SomTrainingSample &sample) const;
  const SomCell *cell(int row, int column) const;
  SomCell *editCell(int row, int column);
  int getN() const { return rows; }
  int getM() const { return columns; }

  static QVector<double> flowScales(int dimension, int referenceWindow);

private:
  double distance(const SomTrainingSample &sample, const SomCell &neuron) const;
  double distanceBetweenCells(int a, int b) const;
  QByteArray sampleKey(const SomTrainingSample &sample) const;

  int rows;
  int columns;
  int dimension;
  int iterations;
  double radius;
  double lambda;
  double learningRate;
  std::vector<std::unique_ptr<SomCell>> network;
  QVector<double> scales;
  QHash<QByteArray, double> knownLabels;
};

#endif // SELFORGANIZEDMAP_H
