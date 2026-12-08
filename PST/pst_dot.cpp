/*
 * Anomaly Detection System for network traffic
 * @license GNU GPL
 * @authors Chudov, Staroletov
 */

#include "pst_dot.h"
#include "pst_node.h"

#include <QDebug>
#include <QSaveFile>
#include <algorithm>

namespace {
QString str2flags(std::string_view str) {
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
           " urg:" + QString::number(urg2) + " rst:" + QString::number(rst2) + "\\n";
  }
  return rez;
}

QString escapeContext(std::string_view context) {
  QString result;
  for (char symbol : context) {
    const auto ch = static_cast<unsigned char>(symbol);
    if (ch < 32 || ch > 126) {
      result += QStringLiteral("\\x%1").arg(ch, 2, 16, QLatin1Char('0'));
      continue;
    }
    if (ch == '\\' || ch == '"')
      result += QLatin1Char('\\');
    result += QLatin1Char(symbol);
  }
  return result;
}
void appendNode(const PstNode &node, QString &dot, int &nextId, int parent) {
  const auto &idStr = node.getString();
  const int id = ++nextId;
  const auto name = QStringLiteral("node%1").arg(id);
  const auto label = idStr.empty() ? QStringLiteral("-") : escapeContext(idStr);
  const bool tcpStates = !idStr.empty() && std::all_of(idStr.begin(), idStr.end(), [](unsigned char ch) {
    return ch >= '0' && ch <= '0' + 63;
  });
  const auto flags = tcpStates ? QStringLiteral("\\n") + str2flags(idStr) : QString();
  dot += name + "[label =\"[" + label + "]" + flags + "\"];\n";
  if (parent)
    dot += QStringLiteral("node%1->%2;\n").arg(parent).arg(name);
  node.forEachChild([&](const PstNode &child) { appendNode(child, dot, nextId, id); });
}
} // namespace

QString renderPstDot(const PstNode &root) {
  int nextId = 0;
  QString dot = "digraph g {\n";
  appendNode(root, dot, nextId, 0);
  dot += '}';
  return dot;
}

bool writePstDot(const PstNode *root, const QString &path) {
  if (!root)
    return false;
  const auto dot = renderPstDot(*root).toUtf8();
  QSaveFile file(path);
  if (file.open(QIODevice::WriteOnly) && file.write(dot) == dot.size() && file.commit())
    return true;
  qWarning().noquote() << file.fileName() << file.errorString();
  return false;
}
