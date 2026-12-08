/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_arithpredictor.h"

PstArithPredictor::PstArithPredictor(PstNode &node) : pst(node), context(pst.subTreeHeight()) {}

PstArithPredictor::~PstArithPredictor() = default;

PstNode *PstArithPredictor::predict(std::span<double> prediction) {
  PstNode *contextNode = pst.get(context.getIterator());
  return contextNode->predict(prediction) ? contextNode : nullptr;
}

void PstArithPredictor::increment(int symbol) { context.add(symbol); }

int PstArithPredictor::alphabetSize() { return pst.getAlphabetSize(); }
