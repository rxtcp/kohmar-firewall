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
#ifndef Q_MOC_RUN
#include <span>
#endif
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
  PstNode(std::string id, std::span<const double> probabilities, unsigned firstSymbol = 0);
  PstNode *get(std::string_view str);
  PstNode *get(char symbol);
  PstNode *get(Context &context);
  const std::string &getString() const;
  void insert(char symbol, std::span<const double> probabilities);
  bool predict(std::span<double> probabilities);
  int getAlphabetSize();
  int subTreeHeight();
  double probability(unsigned symbol) const;
  void retrainProbs(double weight, std::span<const std::size_t> observations, double floor);

  template <typename Visit> void forEachChild(Visit visit) const {
    for (const auto &child : childrens)
      if (child)
        visit(*child);
  }
};

#endif // PSTNODE_H
