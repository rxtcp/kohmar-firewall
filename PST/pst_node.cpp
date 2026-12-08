/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_node.h"
#include <algorithm>
#include <numeric>
#include <stdexcept>
namespace {
std::size_t alphabetLength(std::size_t count) {
  if (count < 1 || count > 256)
    throw std::invalid_argument("Invalid PST alphabet size");
  return count;
}
} // namespace

PstNode::PstNode() : PstNode(256) {}

PstNode::PstNode(int alphabetSize)
    : nextSymProbability(alphabetLength(static_cast<std::size_t>(alphabetSize))),
      childrens(nextSymProbability.size()), isLeaf(true), absize(alphabetSize) {}

PstNode::PstNode(std::string id, std::span<const double> probabilities, unsigned firstSymbol)
    : PstNode(static_cast<int>(alphabetLength(probabilities.size()))) {
  std::ranges::copy(probabilities, nextSymProbability.begin());
  this->firstSymbol = firstSymbol;
  idStr = std::move(id);
}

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

PstNode *PstNode::get(Context &context) {
  if (context.hasNext()) {
    int symbol = context.nextSymbol();
    auto *child = symbol >= 0 && symbol <= 255 ? get(char(symbol)) : nullptr;
    return child ? child->get(context) : this;
  } else {
    return this;
  }
}

const std::string &PstNode::getString() const { return idStr; }

void PstNode::insert(char symbol, std::span<const double> probabilities) {
  const unsigned index = static_cast<unsigned char>(symbol) - firstSymbol;
  if (index >= childrens.size() || probabilities.size() != nextSymProbability.size())
    return;

  isLeaf = false;
  childrens[index] = std::make_unique<PstNode>(symbol + idStr, probabilities, firstSymbol);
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

    for (const auto &child : childrens)
      if (child)
        height = std::max(height, child->subTreeHeight());

    return height + 1;
  }
}

bool PstNode::predict(std::span<double> probabilities) {
  if (probabilities.size() < nextSymProbability.size())
    return false;
  std::ranges::copy(nextSymProbability, probabilities.begin());
  return true;
}

void PstNode::retrainProbs(double weight, std::span<const std::size_t> observations, double floor) {
  if (observations.size() != nextSymProbability.size())
    return;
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
  while (current != symbols.end() &&
         available * static_cast<double>(observations[*current]) < floor * static_cast<double>(total)) {
    available -= floor;
    total -= observations[*current];
    ++current;
  }

  std::vector<double> target(observations.size(), floor);
  for (; current != symbols.end(); ++current)
    target[*current] = available * static_cast<double>(observations[*current]) / static_cast<double>(total);
  const double step = weight / (1. + weight);
  for (std::size_t i = 0; i < nextSymProbability.size(); ++i)
    nextSymProbability[i] += step * (target[i] - nextSymProbability[i]);
}
