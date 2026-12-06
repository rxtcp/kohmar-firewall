/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_node.h"
#include <algorithm>
#include <numeric>
using namespace std;

PstNode::PstNode() : PstNode(256) {}

PstNode::PstNode(int alphabetSize)
    : nextSymProbability(alphabetSize),
      childrens(alphabetSize), isLeaf(true), absize(alphabetSize) {}

PstNode::PstNode(string id, const double *probabilities, int alphabetSize, unsigned firstSymbol)
    : nextSymProbability(probabilities, probabilities + alphabetSize),
      childrens(alphabetSize), isLeaf(true), absize(alphabetSize),
      firstSymbol(firstSymbol), idStr(std::move(id)) {}

PstNode *PstNode::get(std::string_view str) {
  auto *node = this;
  for (auto it = str.rbegin(); it != str.rend(); ++it) {
    auto *child = node->get(*it);
    if (!child)
      break;
    node = child;
  }
  return node;
}

PstNode *PstNode::get(char symbol) {
  const unsigned index = static_cast<unsigned char>(symbol) - firstSymbol;
  return index < unsigned(absize) ? childrens[index].get() : nullptr;
}

PstNode *PstNode::get(Context *context) {
  if (context->hasNext()) {
    int symbol = context->nextSymbol();
    auto *child = symbol >= 0 && symbol <= 255 ? get(char(symbol)) : nullptr;
    return child ? child->get(context) : this;
  } else {
    return this;
  }
}

const string &PstNode::getString() const { return idStr; }

void PstNode::insert(char symbol, const double *probabilities) {
  const unsigned index = static_cast<unsigned char>(symbol) - firstSymbol;
  if (index >= unsigned(absize))
    return;

  isLeaf = false;
  childrens[index].reset(new PstNode(symbol + idStr, probabilities, absize, firstSymbol));
}

double PstNode::probability(unsigned symbol) const {
  const unsigned index = symbol - firstSymbol;
  return index < unsigned(absize) ? nextSymProbability[index] : 0.;
}

int PstNode::getAlphabetSize() { return absize; }

int PstNode::subTreeHeight() {
  int height = 0;

  if (isLeaf) {
    return 0;
  } else {

    for (int i = 0, childH; i < absize; ++i) {
      if (childrens[i] != NULL) {
        childH = childrens[i]->subTreeHeight();
        height = (height > childH) ? height : childH;
      }
    }

    return height + 1;
  }
}

void PstNode::predict(double *pArr) {
  for (int i = 0; i < absize; i++)
    pArr[i] = nextSymProbability[i];
}

void PstNode::retrainProbs(double weight, const std::vector<size_t> &observations, double floor) {
  auto total = std::accumulate(observations.begin(), observations.end(), size_t{0});
  if (!total || weight <= 0.)
    return;

  // Fit all observations at this node together. Symbols below the probability
  // floor are fixed first, then the remaining probability follows their counts.
  std::vector<unsigned> symbols(observations.size());
  std::iota(symbols.begin(), symbols.end(), 0);
  std::sort(symbols.begin(), symbols.end(), [&](unsigned a, unsigned b) {
    return observations[a] < observations[b];
  });
  double available = 1.;
  auto current = symbols.begin();
  while (current != symbols.end() && available * observations[*current] < floor * total) {
    available -= floor;
    total -= observations[*current];
    ++current;
  }

  std::vector<double> target(observations.size(), floor);
  for (; current != symbols.end(); ++current)
    target[*current] = available * observations[*current] / total;
  const double step = weight / (1. + weight);
  for (int i = 0; i < absize; ++i)
    nextSymProbability[i] += step * (target[i] - nextSymProbability[i]);
}
