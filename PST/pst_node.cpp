/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_node.h"
#include <QDebug>
using namespace std;

static int node_id = 0;
static QString treeDot;

PstNode::PstNode() : PstNode(256) {}

PstNode::PstNode(int alphabetSize)
    : ABSIZE(alphabetSize), nextSymProbability(alphabetSize),
      childrens(alphabetSize), isLeaf(true), absize(alphabetSize) {}

PstNode::PstNode(string id, const double *probabilities, int alphabetSize)
    : ABSIZE(alphabetSize),
      nextSymProbability(probabilities, probabilities + alphabetSize),
      childrens(alphabetSize), isLeaf(true), absize(alphabetSize),
      idStr(std::move(id)) {}

PstNode *PstNode::get(string str) {
  int strLen = str.size();

  if (strLen == 0) {
    return this;
  } else {
    int nextSymIndex = static_cast<unsigned char>(str[strLen - 1]);
    char ch = str[strLen - 1]; // last
    // str.erase(strLen - 1);
    str[strLen - 1] = '\0'; // LEAVE?

    if (nextSymIndex < absize && childrens[nextSymIndex]) {
      PstNode *ret = childrens[nextSymIndex]->get(str);
      str[strLen - 1] = ch;
      return ret;
    } else { // therefore this corresponds to the largest suffix
      str[strLen - 1] = ch;
      return this;
    }
  }
}

PstNode *PstNode::get(char symbol) {
  const auto index = static_cast<unsigned char>(symbol);
  return index < absize ? childrens[index].get() : nullptr;
}

PstNode *PstNode::get(Context *context) {
  if (context->hasNext()) {
    int symbol = context->nextSymbol();
    return (symbol >= 0 && symbol < absize && childrens[symbol]) ? childrens[symbol]->get(context) : this;
  } else {
    return this;
  }
}

string PstNode::getString() { return idStr; }

void PstNode::insert(char symbol, const double *probabilities) {
  const auto index = static_cast<unsigned char>(symbol);
  if (index >= absize)
    return;

  isLeaf = false;
  childrens[index].reset(new PstNode(symbol + idStr, probabilities, absize));
}

QString str2flags(string str) {
  QString rez;
  for (unsigned int i = 0; i < str.size(); i++) {
    char cur_state = str[i];
    int cur_state2 = (int)cur_state - 48;
    int fin2 = (cur_state2 / 32);
    cur_state2 -= fin2 * 32;
    int urg2 = (cur_state2 / 16);
    cur_state2 -= urg2 * 16;
    int rst2 = (cur_state2 / 8);
    cur_state2 -= rst2 * 8;
    int psh2 = (cur_state2 / 4);
    cur_state2 -= psh2 * 4;
    int ack2 = (cur_state2 / 2);
    cur_state2 -= ack2 * 2;
    int syn2 = cur_state2;

    rez += "ack:" + QString::number(ack2) + " syn:" + QString::number(syn2) +
           " fin:" + QString::number(fin2) + " psh:" + QString::number(psh2) +
           " urg:" + QString::number(urg2) + " rst:" + QString::number(rst2) +
           "\\n";
  }
  return rez;
}

QString PstNode::printMe() {
  qDebug() << "Printing PST = \n\n" << idStr.c_str() << "\n";
  node_id = 0;
  treeDot = "digraph g {\n";
  this->printRecursively(0, 0);
  treeDot += "}";
  return treeDot;
}

void PstNode::printRecursively(int parent, double prob) {

  node_id++;
  int my_node = node_id;

  if (idStr != "") {

    treeDot += "node" + QString::number(node_id) + "[label =\"[" +
               QString::fromStdString(idStr) + "]" + "\n" + str2flags(idStr) +
               "\"];\n";
  } else {
    treeDot += "node" + QString::number(node_id) + "[label =\"[-]\"];\n";
  }
  if (parent != 0) {
    treeDot += "node" + QString::number(parent) + "->" + "node" +
               QString::number(node_id) + " [label = \"" +
               QString::number(prob) + "\"];" + "\n";
  }

  for (int i = 0; i < absize; i++) {
    if (childrens[i]) {
      childrens[i]->printRecursively(my_node, nextSymProbability[i]);
    }
  }

  // for (int i = 0; i < absize; i++) {
  //  if (childrens[i]) {
  // childrens[i]->printRecursively();
  //  }
  // }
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

void PstNode::retrainProbs(double addKoeff, int index) {
  const double previous = nextSymProbability[index];
  if (previous >= 1. || addKoeff <= 0.)
    return;

  const double updated = std::min(1., previous + addKoeff);
  const double remaining = (1. - updated) / (1. - previous);
  for (double &probability : nextSymProbability)
    probability *= remaining;
  nextSymProbability[index] = updated;
}
