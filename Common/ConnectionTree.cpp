/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "ConnectionTree.h"
#include <QDebug>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <tuple>
#include <vector>

namespace {
using Node = ConnectionTreeNode;

auto key(const Node &node) {
  return std::tie(node.ip_src, node.ip_dest, node.port_src, node.port_dest);
}

int cachedHeight(const Node *node) { return node ? node->subtreeHeight : 0; }

void update(Node &node) {
  const int left = cachedHeight(node.left), right = cachedHeight(node.right);
  node.bal = left - right;
  node.subtreeHeight = 1 + std::max(left, right);
}

Node *rotate(Node *node, bool right) {
  auto *pivot = right ? node->left : node->right;
  if (!pivot)
    return node;
  if (right) {
    node->left = pivot->right;
    pivot->right = node;
  } else {
    node->right = pivot->left;
    pivot->left = node;
  }
  update(*node);
  update(*pivot);
  return pivot;
}

Node *balance(Node *node) {
  update(*node);
  if (node->bal > 1) {
    if (node->left->bal < 0)
      node->left = rotate(node->left, false);
    return rotate(node, true);
  }
  if (node->bal < -1) {
    if (node->right->bal > 0)
      node->right = rotate(node->right, true);
    return rotate(node, false);
  }
  return node;
}

Node *insert(Node *node, const Node &entry) {
  if (!node)
    return new Node(entry);
  auto &child = key(entry) < key(*node) ? node->left : node->right;
  child = insert(child, entry);
  return balance(node);
}

Node *detachLast(Node *node, Node *&last) {
  if (!node->right) {
    last = node;
    return node->left;
  }
  node->right = detachLast(node->right, last);
  return balance(node);
}

Node *erase(Node *node, const Node &entry, int &count) {
  if (!node)
    return nullptr;
  if (key(entry) < key(*node)) {
    node->left = erase(node->left, entry, count);
  } else if (key(*node) < key(entry)) {
    node->right = erase(node->right, entry, count);
  } else {
    --count;
    auto *left = node->left;
    auto *right = node->right;
    delete node;
    if (!left || !right)
      return left ? left : right;
    Node *replacement;
    left = detachLast(left, replacement);
    replacement->left = left;
    replacement->right = right;
    return balance(replacement);
  }
  return balance(node);
}

template<class Visitor>
void inOrder(Node *node, const Visitor &visit) {
  if (node) {
    inOrder(node->left, visit);
    visit(node);
    inOrder(node->right, visit);
  }
}

template<class Visitor>
void postOrder(Node *node, const Visitor &visit) {
  if (node) {
    postOrder(node->left, visit);
    postOrder(node->right, visit);
    visit(node);
  }
}
}

ConnectionTree::~ConnectionTree() { traverse(true); }

void ConnectionTree::insertLeaf(unsigned int src, unsigned int dest,
                                unsigned int srcPort, unsigned int destPort) {
  if (find(src, dest, srcPort, destPort))
    return;
  if (nextId > std::numeric_limits<int>::max() || count == std::numeric_limits<int>::max())
    throw std::overflow_error("ConnectionTree ID limit reached");
  Node entry{src, dest, srcPort, destPort};
  entry.id = static_cast<int>(nextId);
  root = insert(root, entry);
  ++nextId;
  ++count;
}

ConnectionTreeNode *ConnectionTree::traverse(bool deleteall) {
  if (deleteall) {
    postOrder(root, [](Node *node) { delete node; });
    root = nullptr;
    count = 0;
    return nullptr;
  }
  Node *result = root;
  int selected = count / 2;
  postOrder(root, [&](Node *node) { if (--selected == 0) result = node; });
  return result;
}

ConnectionTreeNode *ConnectionTree::find(unsigned int src, unsigned int dest,
                                         unsigned int srcPort, unsigned int destPort) {
  const Node wanted{src, dest, srcPort, destPort};
  auto *node = root;
  while (node && key(*node) != key(wanted))
    node = key(wanted) < key(*node) ? node->left : node->right;
  return node;
}

void ConnectionTree::del(unsigned int src, unsigned int dest,
                         unsigned int srcPort, unsigned int destPort) {
  root = erase(root, Node{src, dest, srcPort, destPort}, count);
}

void ConnectionTree::leftRootRight() { inOrder(root, [](Node *) {}); }

void ConnectionTree::print() {
  inOrder(root, [](const Node *node) {
    qDebug() << node->ip_src << ':' << node->port_src << "->" << node->ip_dest << ':' << node->port_dest
             << "id=" << node->id << "left=" << (node->left ? node->left->id : -1)
             << "right=" << (node->right ? node->right->id : -1);
  });
}

void ConnectionTree::move(bool right, ConnectionTreeNode *node, ConnectionTreeNode *parent) {
  if (!node)
    return;
  std::vector<Node *> ancestors;
  auto **position = &root;
  while (*position && *position != node) {
    auto *current = *position;
    ancestors.push_back(current);
    position = key(*node) < key(*current) ? &current->left : &current->right;
  }
  if (*position != node || (ancestors.empty() ? nullptr : ancestors.back()) != parent)
    return;
  *position = rotate(node, right);
  for (auto ancestor = ancestors.rbegin(); ancestor != ancestors.rend(); ++ancestor)
    update(**ancestor);
}

int ConnectionTree::height(ConnectionTreeNode *node) {
  return node ? 1 + std::max(height(node->left), height(node->right)) : 0;
}

int ConnectionTree::balanceCount(ConnectionTreeNode *node) {
  int imbalanced = 0;
  postOrder(node, [&](Node *entry) {
    update(*entry);
    if (entry->bal < -1 || entry->bal > 1)
      ++imbalanced;
  });
  return imbalanced;
}

bool ConnectionTree::isEqual(ConnectionTreeNode *a, ConnectionTreeNode *b) { return key(*a) == key(*b); }
bool ConnectionTree::isGreather(ConnectionTreeNode *a, ConnectionTreeNode *b) { return key(*a) > key(*b); }
