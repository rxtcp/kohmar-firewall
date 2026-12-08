/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_context.h"

#include <algorithm>

Context::Context(int maximumLength) : context(static_cast<std::size_t>(std::max(0, maximumLength))) {}

Context::~Context() = default;

void Context::add(int symbol) {
  if (context.empty())
    return;
  context[nextAddIndex] = symbol;
  nextAddIndex = (nextAddIndex + 1) % context.size();
  population = std::min(population + 1, context.size());
}

bool Context::hasNext() { return iterCount != population; }

int Context::nextSymbol() {
  int sym = context[iterInd];
  iterInd = indexBefore(iterInd);
  iterCount++;
  return sym;
}

std::size_t Context::indexBefore(std::size_t index) const {
  return index == 0 ? context.size() - 1 : index - 1;
}

Context &Context::getIterator() {
  iterInd = context.empty() ? 0 : indexBefore(nextAddIndex);
  iterCount = 0;
  return *this;
}
