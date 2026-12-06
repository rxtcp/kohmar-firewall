/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#ifndef PSTNODE_H
#define PSTNODE_H

#include "pst_context.h"
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <string_view>
#include <memory>
#include <vector>

class PstNode {
protected:
  std::vector<double> nextSymProbability;
  std::vector<std::unique_ptr<PstNode>> childrens;
  bool isLeaf;
  int absize;
  unsigned firstSymbol = 0;
  std::string idStr;

public:
  PstNode();
  PstNode(int abSize);
  PstNode(std::string idStr, const double *_nextSymProbability, int alphabetSize, unsigned firstSymbol = 0);
  PstNode *get(std::string_view str);
  PstNode *get(char symbol);
  PstNode *get(Context *context);
  const std::string &getString() const;
  void insert(char symbol, const double *_nextSymProbability);
  void predict(double *pArr);
  int getAlphabetSize();
  int subTreeHeight();
  double probability(unsigned symbol) const;
  void retrainProbs(double weight, const std::vector<size_t> &observations, double floor);

  template <typename Visit> void forEachChild(Visit visit) const {
    for (const auto &child : childrens)
      if (child)
        visit(*child);
  }
};

#endif // PSTNODE_H
