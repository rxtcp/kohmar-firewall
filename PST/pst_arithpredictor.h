/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef PSTARITHPREDICTOR_H_
#define PSTARITHPREDICTOR_H_

#include "pst_context.h"
#include "pst_node.h"

class PstArithPredictor {
private:
  PstNode &pst;
  Context context;

public:
  explicit PstArithPredictor(PstNode &node);
  PstArithPredictor(const PstArithPredictor &) = delete;
  PstArithPredictor &operator=(const PstArithPredictor &) = delete;
  virtual ~PstArithPredictor();

  int alphabetSize();
  void increment(int symbol);
  PstNode *predict(std::span<double> prediction);
};

#endif // PSTARITHPREDICTOR_H_
