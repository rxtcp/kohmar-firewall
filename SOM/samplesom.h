/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef SAMPLESOM_H
#define SAMPLESOM_H

#include <QDebug>
#include <QFile>
#include <QMessageBox>
#include <QObject>
#include <QTextStream>
#include <QXmlStreamReader>

#include <stdio.h>

#include "neuron.h"

class SampleSom : public Neuron {

public:
  static constexpr int maximumWindow = 300;
  static constexpr int maximumTrainingRecords = 16000;
  explicit SampleSom(int _dimension);
  static QList<SampleSom *> loadFromFile(const QString &fileName, QString *error = nullptr,
                                          int *referenceWindow = nullptr);

  static bool save(const QString &path, const QList<SampleSom *> &samples, int referenceWindow,
                   bool append, bool normalLabel, QString &error);
  bool isValid() const;
  bool isValidFlow(int referenceWindow = 0) const;
};

#endif // SAMPLESOM_H
