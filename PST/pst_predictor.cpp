/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_predictor.h"
#include <QDebug>
#include <QSaveFile>
#include <algorithm>
#include <limits>
#include <unordered_map>

PstPredictor::PstPredictor() : root(nullptr) {}

void PstPredictor::init(int _abSize, double _pMin, double _alpha, double _gamma,
                        double _r, int _vmmOrder, double _retrainKoeff, unsigned firstSymbol) {
  delete root;
  root = nullptr;
  this->abSize = _abSize;
  this->firstSymbol = firstSymbol;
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
  PstBuilder builder(abSize, firstSymbol);
  auto *trained = builder.build(&samples, pMin, alpha, gamma, r, vmmOrder);
  delete root;
  root = trained;
}

void PstPredictor::learn(Samples *samples) {
  PstBuilder builder(abSize, firstSymbol);
  auto *trained = builder.build(samples, pMin, alpha, gamma, r, vmmOrder);
  delete root;
  root = trained;
  if (!root)
    return;

  const QByteArray dot = root->printMe().toUtf8();
  QSaveFile file(fname + ".dot");
  if (!file.open(QIODevice::WriteOnly) || file.write(dot) != dot.size() || !file.commit())
    qWarning().noquote() << file.fileName() << file.errorString();
}

PstNode *PstPredictor::nodeFor(std::string_view sequence, size_t position) const {
  const size_t count = std::min(position, static_cast<size_t>(vmmOrder));
  return root->get(sequence.substr(position - count, count));
}

double PstPredictor::logEval(std::string_view sequence, size_t first) const {
  if (!root)
    return std::numeric_limits<double>::quiet_NaN();

  double evaluation = 0.;
  for (size_t position = first; position < sequence.size(); ++position) {
    const auto symbol = static_cast<unsigned char>(sequence[position]);
    evaluation -= std::log(nodeFor(sequence, position)->probability(symbol));
  }
  return evaluation;
}

std::optional<double> PstPredictor::scoreWindow(std::string_view sequence, size_t first,
                                                double probabilityFloor) const {
  if (!root || first >= sequence.size())
    return std::nullopt;
  const double maximum = -std::log(probabilityFloor) * (sequence.size() - first);
  return std::clamp(100. * logEval(sequence, first) / maximum, 0., 100.);
}

double PstPredictor::predict(char symbol, std::string_view context) const {
  const auto index = static_cast<unsigned char>(symbol);
  return root ? nodeFor(context, context.size())->probability(index) : 0.;
}

void PstPredictor::retrainForSeq(std::string_view sequence, size_t first) {
  if (!root || !std::isfinite(retrainKoeff) || retrainKoeff <= 0.)
    return;

  std::unordered_map<PstNode *, std::vector<size_t>> observations;
  for (size_t position = first; position < sequence.size(); ++position) {
    const unsigned symbol = static_cast<unsigned char>(sequence[position]) - firstSymbol;
    if (symbol >= unsigned(abSize))
      return;
    auto *node = nodeFor(sequence, position);
    auto counts = observations.try_emplace(node, abSize);
    ++counts.first->second[symbol];
  }
  for (const auto &[node, counts] : observations)
    node->retrainProbs(retrainKoeff, counts, gamma);
}
