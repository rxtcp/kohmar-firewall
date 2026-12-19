#include "som_demo_session.h"

#include <QCommandLineParser>
#include <QCoreApplication>
#include <QDebug>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <cstdio>
#include <cstdlib>

namespace {
QJsonArray coefficients(const SelfOrganizedMap &map) {
  QJsonArray rows;
  for (int row = 0; row < SomDemoSession::rows; ++row) {
    QJsonArray columns;
    for (int column = 0; column < SomDemoSession::columns; ++column) {
      const auto &cell = *map.cell(row, column);
      QJsonArray weights;
      for (int dimension = 0; dimension < cell.getDimension(); ++dimension)
        weights.append(cell.coefficient(dimension));
      columns.append(QJsonObject{{"weights", weights}, {"score", cell.getAnomaly()}});
    }
    rows.append(columns);
  }
  return rows;
}
} // namespace

int main(int argc, char **argv) {
  QCoreApplication app(argc, argv);
  QCommandLineParser options;
  options.setApplicationDescription("Train a SOM and score the supplied recognition vector");
  options.addHelpOption();
  options.process(app);
  if (!options.positionalArguments().isEmpty())
    options.showHelp(EXIT_FAILURE);

  std::srand(1729);
  SomDemoSession session;
  const auto loaded = session.load();
  if (!session.map() || !loaded.recognitionError.isEmpty()) {
    qCritical().noquote() << loaded.trainingError + loaded.recognitionError;
    return EXIT_FAILURE;
  }
  const auto initial = coefficients(*session.map());
  QString error;
  const std::atomic_bool stopping{false};
  auto trained = session.train(error, stopping);
  if (!trained || !session.install(std::move(trained))) {
    qCritical().noquote() << "Cannot train diagnostic SOM:" << error;
    return EXIT_FAILURE;
  }
  const auto result = session.recognize();
  if (!result) {
    qCritical("Cannot score the recognition vector");
    return EXIT_FAILURE;
  }
  const QJsonObject report{
      {"format_version", 1},
      {"initial", initial},
      {"trained", coefficients(*session.map())},
      {"winner", QJsonObject{{"row", result->row}, {"column", result->column}, {"score", result->score}}}};
  const auto output = QJsonDocument(report).toJson();
  return std::fwrite(output.constData(), 1, output.size(), stdout) == std::size_t(output.size())
             ? EXIT_SUCCESS
             : EXIT_FAILURE;
}
