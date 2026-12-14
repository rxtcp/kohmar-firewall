#include "packet_receiver_impl.h"

#include <QFile>
#include <QFileInfo>
#include <QLockFile>
#include <QUuid>
#include <algorithm>
#include <cmath>
#include <fstream>
#include <iomanip>

namespace {
constexpr qint64 feedbackLimit = 16 * 1024 * 1024;
constexpr int feedbackRecordLimit = PacketReceiver::maximumRecordedTcpStates * 4 + 128;

bool validTcpStates(const QByteArray &states) {
  return std::all_of(states.begin(), states.end(),
                     [](unsigned char symbol) { return symbol >= '0' && symbol <= '0' + 63; });
}

std::optional<QString> tcpTrainingEpoch(const QString &path) {
  if (!QFileInfo(path).isFile())
    return std::nullopt;
  std::ifstream input(QFile::encodeName(path).constData());
  std::string marker;
  if (!(input >> std::setw(65) >> marker))
    return std::nullopt;
  if (marker != "#feedback-epoch")
    return QString{};
  std::string identifier;
  if (!(input >> std::setw(65) >> identifier))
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
  if (journal.exists() && !QFileInfo(path).isFile()) {
    error = QString("Not a regular feedback file: %1").arg(path);
    return false;
  }
  if (!journal.open(QIODevice::ReadWrite | QIODevice::Unbuffered)) {
    error = journal.errorString();
    return false;
  }
  const auto size = journal.size();
  if (size > feedbackLimit) {
    error = QStringLiteral("TCP feedback journal exceeds 16 MiB");
    return false;
  }
  qint64 complete = size;
  char last = '\n';
  if (size && (!journal.seek(size - 1) || !journal.getChar(&last))) {
    error = journal.errorString();
    return false;
  }
  if (last != '\n') {
    const auto start = std::max<qint64>(0, size - feedbackRecordLimit);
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
  if (record.size() > feedbackLimit - complete) {
    error = QStringLiteral("TCP feedback journal exceeds 16 MiB");
    return false;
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

void PacketReceiver::Impl::TcpModels::load(const QHash<QString, QString> &files, double feedbackCoefficient,
                                           bool loadFeedback) {
  for (size_t index = 0; index < names.size(); ++index) {
    const QString name = QString::fromLatin1(names[index]);
    Samples samples;
    QString error;
    const int count = samples.loadFromFile(QFile::encodeName(files.value(name + ".samples")).constData(),
                                           &feedbackEpochs[index], '0', '0' + 63, &error);
    if (count <= 0) {
      qWarning() << "No training sequences for TCP model" << name << error;
      errors.append(name);
      continue;
    }

    auto &predictor = predictors[index];
    predictor.init(64, .0001, 0., scoreFloor, 1.05, order, feedbackCoefficient, '0');
    predictor.learn(samples);
    if (!loadFeedback)
      continue;
    QFile feedback(files.value(name + ".feedback"));
    if (QFileInfo(feedback.fileName()).isFile() && feedback.open(QIODevice::ReadOnly)) {
      if (feedback.size() > feedbackLimit) {
        qWarning() << "TCP feedback journal exceeds 16 MiB" << feedback.fileName();
        errors.append(name);
        continue;
      }
      while (!feedback.atEnd()) {
        const auto line = feedback.readLine(feedbackRecordLimit + 1);
        if (!line.endsWith('\n')) {
          if (!feedback.atEnd())
            qWarning() << "TCP feedback record exceeds its limit" << feedback.fileName();
          break;
        }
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
        predictor.retrainForSeq(
            std::string_view(history.constData(), static_cast<std::size_t>(history.size())),
            static_cast<std::size_t>(prefix.size()));
      }
      predictor.setRetrainCoefficient(feedbackCoefficient);
    } else if (feedback.exists()) {
      qWarning() << "Could not read TCP feedback" << feedback.fileName() << feedback.errorString();
    }
  }
}

QString PacketReceiver::Impl::tcpTrainingFile(detection::LearnProtocol protocol) const {
  auto predictor = detection::predictorForTraining(protocol);
  if (predictor == detection::TcpPredictor::Unknown)
    predictor = detection::TcpPredictor::Common;
  return dataFiles.value(QString::fromLatin1(TcpModels::names[TcpModels::index(predictor)]) + ".samples");
}

detection::FeedbackFailure PacketReceiver::Impl::saveTcpFeedback(const QByteArray &sequence,
                                                                 detection::TcpPredictor predictor,
                                                                 const QByteArray &context) {
  using Error = detection::FeedbackError;
  const auto index = TcpModels::index(predictor);
  if (index >= tcpModels.predictors.size() || sequence.isEmpty() ||
      sequence.size() > maximumRecordedTcpStates || context.size() > maximumRecordedTcpStates ||
      !validTcpStates(sequence) || !validTcpStates(context))
    return Error{Error::Reason::InvalidRecord};
  QString currentEpoch;
  double coefficient;
  {
    std::lock_guard<std::mutex> lock(processingMutex);
    if (!tcpModels.predictors[index].root)
      return Error{Error::Reason::ModelUnavailable};
    currentEpoch = tcpModels.feedbackEpochs[index];
    coefficient = training.tcpFeedback;
  }
  const auto name = QString::fromLatin1(TcpModels::names[index]);
  const auto samples = dataFiles.value(name + ".samples");
  QLockFile sampleLock(samples + ".lock");
  if (!sampleLock.tryLock(0))
    return Error{Error::Reason::SamplesBusy, {}, samples};
  if (tcpTrainingEpoch(samples) != currentEpoch)
    return Error{Error::Reason::SamplesChanged, {}, samples};
  const auto path = dataFiles.value(name + ".feedback");
  const auto epoch = currentEpoch.isEmpty() ? QByteArray("-") : currentEpoch.toLatin1();
  const auto prefix = context.isEmpty() ? QByteArray("-") : context.toHex();
  const auto record =
      epoch + ' ' + QByteArray::number(coefficient, 'g', 17) + ' ' + prefix + ' ' + sequence.toHex() + '\n';
  QString error;
  if (!appendTcpFeedback(path, record, error)) {
    qWarning() << "Could not save TCP feedback" << path << error;
    return Error{Error::Reason::WriteFailed, std::move(error), path};
  }
  const auto history = context + sequence;
  std::lock_guard<std::mutex> lock(processingMutex);
  auto &model = tcpModels.predictors[index];
  model.setRetrainCoefficient(coefficient);
  model.retrainForSeq(std::string_view(history.constData(), static_cast<std::size_t>(history.size())),
                      static_cast<std::size_t>(context.size()));
  model.setRetrainCoefficient(training.tcpFeedback);
  return std::nullopt;
}
