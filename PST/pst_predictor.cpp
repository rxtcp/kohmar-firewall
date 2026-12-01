/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_predictor.h"
#include <QDebug>
#include <limits>

PstPredictor::PstPredictor() {
  root = NULL;
  NEGATIVE_INVERSE_LOG_2 = -((double)1 / log(2.0));
}

void PstPredictor::init(int _abSize, double _pMin, double _alpha, double _gamma,
                        double _r, int _vmmOrder, double _retrainKoeff) {
  this->abSize = _abSize;
  this->pMin = _pMin;
  this->alpha = _alpha;
  this->gamma = _gamma;
  this->r = _r;
  this->vmmOrder = _vmmOrder;
  this->retrainKoeff = _retrainKoeff;
}

PstPredictor::~PstPredictor() { delete root; }

void PstPredictor::learn(char *trainingSequence) {
  Samples samples;
  samples.add(trainingSequence);
  PstBuilder builder(abSize);
  auto *trained = builder.build(&samples, pMin, alpha, gamma, r, vmmOrder);
  delete root;
  root = trained;
}

void PstPredictor::learn(Samples *samples) {
  PstBuilder builder(abSize);
  auto *trained = builder.build(samples, pMin, alpha, gamma, r, vmmOrder);
  delete root;
  root = trained;
  if (!root)
    return;

  const QByteArray dot = root->printMe().toLocal8Bit();
  if (FILE *file = fopen((fname + ".dot").toLocal8Bit(), "w")) {
    fwrite(dot.constData(), 1, dot.size(), file);
    fclose(file);
  }
}

double PstPredictor::logEval(char *seq) {
  if (!root)
    return std::numeric_limits<double>::quiet_NaN();

  std::vector<double> probabilities(abSize);
  PstArithPredictor predictor(root);
  double eval = 0.;
  for (const char *next = seq; *next; ++next) {
    const auto symbol = static_cast<unsigned char>(*next);
    if (symbol >= abSize)
      return MAX_VAL;
    predictor.predict(probabilities.data());
    eval -= log(probabilities[symbol]);
    predictor.increment(symbol);
  }
  return eval > MAX_VAL ? MAX_VAL : eval;
}

double PstPredictor::predict(char c, char *seq) {
  const auto symbol = static_cast<unsigned char>(c);
  if (!root || symbol >= abSize)
    return 0.;

  std::vector<double> probabilities(abSize);
  PstArithPredictor predictor(root);
  for (const char *next = seq; *next; ++next)
    predictor.increment(static_cast<unsigned char>(*next));
  predictor.predict(probabilities.data());
  return probabilities[symbol];
}

void PstPredictor::retrainForSeq(char *seq) {
  if (!root)
    return;

  std::vector<double> probabilities(abSize);
  PstArithPredictor predictor(root);
  for (const char *next = seq; *next; ++next) {
    const auto symbol = static_cast<unsigned char>(*next);
    if (symbol >= abSize)
      return;
    PstNode *node = predictor.predict(probabilities.data());
    node->retrainProbs(probabilities[symbol] * retrainKoeff, symbol);
    predictor.increment(symbol);
  }
}
