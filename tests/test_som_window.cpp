#include "SOM/mainwindow.h"
#include "Capture/packet_receiver.h"
#include "temporary_files.h"

#include <QtTest>
#include <QListWidget>
#include <QMessageBox>
#include <QPushButton>
#include <QTableWidget>

class SomWindowTest : public QObject {
    Q_OBJECT

private slots:
    void missingSamplesDisableTrainingAndRecognition() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        MainWindow window;
        auto *initial = window.findChild<QListWidget *>("initialWeights");
        QTRY_VERIFY(initial->item(0)->text().contains("Cannot open"));
        QVERIFY(!window.findChild<QPushButton *>("trainButton")->isEnabled());
        QVERIFY(!window.findChild<QPushButton *>("recognizeButton")->isEnabled());
    }

    void malformedRecognitionVectorKeepsRecognitionDisabled() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "2\n30 1 2\n"));
        QVERIFY(writeFile("toRecognize.dat", "3\ninvalid\n"));
        MainWindow window;
        auto *train = window.findChild<QPushButton *>("trainButton");
        QTRY_VERIFY(train->isEnabled());
        train->click();
        QTRY_VERIFY(train->isEnabled());
        QVERIFY(!window.findChild<QPushButton *>("recognizeButton")->isEnabled());
    }

    void impossibleTrafficFeaturesKeepRecognitionDisabled() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "8\n#window 20\n0 28 1 0 0 0 100 20 0\n"));
        QVERIFY(writeFile("toRecognize.dat", "28 1 0 0 0 100 20 1\n"));
        MainWindow window;
        auto *train = window.findChild<QPushButton *>("trainButton");
        QTRY_VERIFY(train->isEnabled());
        train->click();
        QTRY_VERIFY(train->isEnabled());
        QVERIFY(!window.findChild<QPushButton *>("recognizeButton")->isEnabled());
    }

    void trainingAndRecognitionPopulateTheGridAndWinnerPanel() {
        std::srand(1729);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "1\n25 0.25\n"));
        QVERIFY(writeFile("toRecognize.dat", "0,25\n"));

        MainWindow window;
        auto *grid = window.findChild<QTableWidget *>("somGrid");
        auto *initial = window.findChild<QListWidget *>("initialWeights");
        auto *trained = window.findChild<QListWidget *>("trainedWeights");
        auto *result = window.findChild<QListWidget *>("recognitionResult");
        QVERIFY(grid && initial && trained && result);
        QCOMPARE(grid->rowCount(), 15);
        QCOMPARE(grid->columnCount(), 15);
        QTRY_COMPARE(initial->count(), 225);

        window.show();
        auto *train = window.findChild<QPushButton *>("trainButton");
        auto *recognize = window.findChild<QPushButton *>("recognizeButton");
        QVERIFY(!recognize->isEnabled());
        train->setFocus();
        QTRY_VERIFY(train->hasFocus());
        QTest::keyClick(train, Qt::Key_Space);
        QTRY_VERIFY(recognize->isEnabled());
        QCOMPARE(trained->count(), 225);
        recognize->setFocus();
        QTRY_VERIFY(recognize->hasFocus());
        QTest::keyClick(recognize, Qt::Key_Space);
        QCOMPARE(result->count(), 4);
        QCOMPARE(result->item(0)->text(), QString("WINNER:"));
        QVERIFY(result->item(1)->text().startsWith("Anomaly = "));
        QCOMPARE(grid->findItems("w", Qt::MatchExactly).size(), 1);

        auto *winner = grid->findItems("w", Qt::MatchExactly).first();
        QString details;
        QTimer::singleShot(0, [&] {
            if (auto *box = qobject_cast<QMessageBox *>(QApplication::activeModalWidget())) {
                details = box->text();
                box->accept();
            }
        });
        QVERIFY(QMetaObject::invokeMethod(&window, "on_somGrid_cellClicked", Q_ARG(int, winner->row()),
                                          Q_ARG(int, winner->column())));
        QCOMPARE(result->item(1)->text(), QString("Anomaly = 25"));
        QVERIFY(std::abs(details.toDouble() - 25.) < .01);

        const auto learned = trained->item(0)->text();
        train->click();
        QVERIFY(!train->isEnabled());
        QCOMPARE(trained->item(0)->text(), learned);
        QTRY_VERIFY(train->isEnabled());
        QCOMPARE(result->count(), 0);
        QVERIFY(grid->findItems("w", Qt::MatchExactly).isEmpty());
    }

    void closingDuringTrainingCancelsTheCandidate() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QByteArray samples("1\n");
        for (int i = 0; i < 8000; ++i)
            samples.append("25 0.25\n");
        QVERIFY(writeFile("flow.samples", samples));
        QVERIFY(writeFile("toRecognize.dat", "0.25\n"));
        auto window = std::make_unique<MainWindow>();
        window->show();
        auto *train = window->findChild<QPushButton *>("trainButton");
        QTRY_VERIFY(train->isEnabled());
        train->click();
        QVERIFY(!train->isEnabled());
        QElapsedTimer elapsed;
        elapsed.start();
        QVERIFY(window->close());
        window.reset();
        QVERIFY(elapsed.elapsed() < 1500);
    }

    void demonstratorAndAdsScoreTheSameHeldOutVectorWithWindowMetadata() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "8\n#window 40\n0 28 1 0 0 0 100 40 0\n"
                                             "80 40 10 0 100 3 0 40 0\n"));
        QVERIFY(writeFile("ads.settings", "som_iterations=40\nsom_radius=3\nsom_rate=.3\n"));
        QVERIFY(writeFile("toRecognize.dat", "1500 1 0 0 0 100 0 0\n"));
        SomTrainingSample input(8);
        const double values[]{1500, 1, 0, 0, 0, 100, 0, 0};
        QVERIFY(input.setCoefficients(values));
        PacketReceiver ads;
        const auto expected = ads.flowModel()->score(input);
        MainWindow demo;
        QVERIFY(QMetaObject::invokeMethod(&demo, "on_somGrid_cellClicked", Q_ARG(int, -1), Q_ARG(int, 0)));
        auto *train = demo.findChild<QPushButton *>("trainButton");
        auto *recognize = demo.findChild<QPushButton *>("recognizeButton");
        QTRY_VERIFY(train->isEnabled());
        train->click();
        QTRY_VERIFY(recognize->isEnabled());
        recognize->click();
        auto *result = demo.findChild<QListWidget *>("recognitionResult");
        QVERIFY(result->count() >= 2);
        QCOMPARE(result->item(1)->text(), "Anomaly = " + QString::number(expected.value().anomaly));
    }
};

QTEST_MAIN(SomWindowTest)
#include "test_som_window.moc"
