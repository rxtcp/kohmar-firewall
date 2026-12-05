/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef PSTPREDICTOR_H
#define PSTPREDICTOR_H

#include "pst_arithpredictor.h"
#include "pst_builder.h"
#include "pst_common.h"
#include "pst_node.h"
#include "pst_samples.h"
#include <QString>
#include <math.h>
#include <optional>

class PstPredictor {
protected:
  int abSize = 256;
  unsigned firstSymbol = 0;
  double pMin = .0001;
  double alpha = 0.;
  double gamma = .0001;
  double r = 1.05;
  int vmmOrder = 0;
  double retrainKoeff = 0.;
  QString fname;
  PstNode *nodeFor(std::string_view sequence, size_t position) const;

public:
  PstNode *root;
  PstPredictor();
  PstPredictor(const PstPredictor &) = delete;
  PstPredictor &operator=(const PstPredictor &) = delete;
  ~PstPredictor();
  void init(int _abSize, double _pMin, double _alpha, double _gamma, double _r,
            int _vmmOrder, double _retrainKoeff, unsigned firstSymbol = 0);
  void learn(char *trainingSequence);
  void learn(Samples *smps);
  void setRetrainCoefficient(double value) { retrainKoeff = value; }
  void retrainForSeq(std::string_view sequence, size_t first = 0);
  double logEval(std::string_view sequence, size_t first = 0) const;
  std::optional<double> scoreWindow(std::string_view sequence, size_t first, double probabilityFloor) const;
  double predict(char symbol, std::string_view context) const;
  void setName(QString fname) { this->fname = fname; }
};

#endif // PSTPREDICTOR_H
