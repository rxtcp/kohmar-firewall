#include "packet_receiver_impl.h"
#include "../PST/pst_dot.h"
#include "ads_paths.h"

#include <QFile>
#include <QLockFile>
#include <QUuid>
#include <algorithm>
#include <cmath>
#include <fstream>

namespace {
bool validTcpStates(const QByteArray &states) {
  return std::all_of(states.begin(), states.end(),
                     [](unsigned char symbol) { return symbol >= '0' && symbol <= '0' + 63; });
}

std::optional<QString> tcpTrainingEpoch(const QString &path) {
  std::ifstream input(QFile::encodeName(path).constData());
  std::string marker;
  if (!(input >> marker))
    return std::nullopt;
  if (marker != "#feedback-epoch")
    return QString{};
  std::string identifier;
  if (!(input >> identifier))
    return std::nullopt;
  const QUuid epoch(QString::fromStdString(identifier));
  return epoch.isNull() ? std::nullopt : std::optional<QString>(epoch.toString(QUuid::WithoutBraces));
}

bool appendTcpFeedback(const QString &path, const QByteArray &record, QString &error) {
  QLockFile lock(path + ".lock");
  if (!lock.tryLock(0)) {
    error = QString("Cannot lock %1").arg(path);
    return false;
  }
  QFile journal(path);
  if (!journal.open(QIODevice::ReadWrite | QIODevice::Unbuffered)) {
    error = journal.errorString();
    return false;
  }
  const auto size = journal.size();
  qint64 complete = size;
  char last = '\n';
  if (size && (!journal.seek(size - 1) || !journal.getChar(&last))) {
    error = journal.errorString();
    return false;
  }
  if (last != '\n') {
    const auto start = std::max<qint64>(0, size - PacketReceiver::maximumRecordedTcpStates * 4 - 128);
    if (!journal.seek(start)) {
      error = journal.errorString();
      return false;
    }
    const auto end = journal.read(size - start);
    const auto boundary = end.lastIndexOf('\n');
    if (end.size() != size - start || (boundary < 0 && start != 0)) {
      error = QStringLiteral("Cannot locate the last complete feedback record");
      return false;
    }
    complete = start + boundary + 1;
  }
  if (complete != size && !journal.resize(complete)) {
    error = journal.errorString();
    return false;
  }
  if (journal.seek(complete) && journal.write(record) == record.size()) {
    int flushed;
    do {
      flushed = fdatasync(journal.handle());
    } while (flushed < 0 && errno == EINTR);
    if (!flushed)
      return true;
    error = QString::fromLocal8Bit(strerror(errno));
  } else {
    error = journal.errorString();
  }
  if (!journal.resize(complete))
    error += QStringLiteral(". An incomplete record remains on disk.");
  return false;
}
} // namespace

void PacketReceiver::Impl::TcpModels::load(double feedbackCoefficient) {
  for (size_t index = 0; index < names.size(); ++index) {
    const QString name = QString::fromLatin1(names[index]);
    Samples samples;
    const int count = samples.loadFromFile(QFile::encodeName(AdsPaths::file(name + ".samples")).constData(),
                                           &feedbackEpochs[index], '0', '0' + 63);
    if (count <= 0) {
      qWarning() << "No training sequences for TCP model" << name;
      errors.append(name);
      continue;
    }

    auto &predictor = predictors[index];
    predictor.init(64, .0001, 0., scoreFloor, 1.05, order, feedbackCoefficient, '0');
    predictor.learn(&samples);
    writePstDot(predictor.root.get(), AdsPaths::file(name + ".dot"));
    QFile feedback(AdsPaths::file(name + ".feedback"));
    if (feedback.open(QIODevice::ReadOnly)) {
      while (!feedback.atEnd()) {
        const auto line = feedback.readLine();
        if (!line.endsWith('\n'))
          break;
        const auto fields = line.simplified().split(' ');
        const auto epoch =
            feedbackEpochs[index].isEmpty() ? QByteArray("-") : feedbackEpochs[index].toLatin1();
        const bool legacy = fields.size() == 2 && epoch == "-";
        if (!legacy && (fields.size() != 4 || fields[0] != epoch))
          continue;
        bool ok = false;
        const double coefficient = fields[legacy ? 0 : 1].toDouble(&ok);
        if (!ok || !std::isfinite(coefficient) || coefficient < 0. || coefficient > 99.99)
          continue;
        const QByteArray states = QByteArray::fromHex(fields.last());
        const auto prefix = legacy || fields[2] == "-" ? QByteArray() : QByteArray::fromHex(fields[2]);
        if (states.isEmpty() || states.toHex() != fields.last() || !validTcpStates(states) ||
            (!legacy && fields[2] != "-" && (prefix.toHex() != fields[2] || !validTcpStates(prefix))))
          continue;
        predictor.setRetrainCoefficient(coefficient);
        const auto history = prefix + states;
        predictor.retrainForSeq(std::string_view(history.constData(), history.size()), prefix.size());
      }
      predictor.setRetrainCoefficient(feedbackCoefficient);
    } else if (feedback.exists()) {
      qWarning() << "Could not read TCP feedback" << feedback.fileName() << feedback.errorString();
    }
  }
}

bool PacketReceiver::Impl::retrainPredictor(const QByteArray &sequence, int predictor,
                                            const QByteArray &context) {
  if (predictor < 1 || predictor > static_cast<int>(tcpModels.predictors.size()) || sequence.isEmpty() ||
      sequence.size() > maximumRecordedTcpStates || context.size() > maximumRecordedTcpStates ||
      !validTcpStates(sequence) || !validTcpStates(context))
    return false;
  QString currentEpoch;
  double coefficient;
  {
    std::lock_guard<std::mutex> lock(processingMutex);
    if (!tcpModels.predictors[predictor - 1].root)
      return false;
    currentEpoch = tcpModels.feedbackEpochs[predictor - 1];
    coefficient = training.tcpFeedback;
  }
  const auto name = QString::fromLatin1(TcpModels::names[predictor - 1]);
  const auto samples = AdsPaths::file(name + ".samples");
  QLockFile sampleLock(samples + ".lock");
  if (!sampleLock.tryLock(0) || tcpTrainingEpoch(samples) != currentEpoch)
    return false;
  const auto path = AdsPaths::file(name + ".feedback");
  const auto epoch = currentEpoch.isEmpty() ? QByteArray("-") : currentEpoch.toLatin1();
  const auto prefix = context.isEmpty() ? QByteArray("-") : context.toHex();
  const auto record =
      epoch + ' ' + QByteArray::number(coefficient, 'g', 17) + ' ' + prefix + ' ' + sequence.toHex() + '\n';
  QString error;
  if (!appendTcpFeedback(path, record, error)) {
    qWarning() << "Could not save TCP feedback" << path << error;
    return false;
  }
  const auto history = context + sequence;
  std::lock_guard<std::mutex> lock(processingMutex);
  auto &model = tcpModels.predictors[predictor - 1];
  model.setRetrainCoefficient(coefficient);
  model.retrainForSeq(std::string_view(history.constData(), history.size()), context.size());
  model.setRetrainCoefficient(training.tcpFeedback);
  return true;
}
