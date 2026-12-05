#include "SOM/mainwindow.h"
#include "Common/packsreceiver.h"
#include "temporary_files.h"

#include <QtTest>
#include <QListWidget>
#include <QPushButton>
#include <QTableWidget>

class SomWindowTest : public QObject {
    Q_OBJECT

private slots:
    void missingSamplesDisableTrainingAndRecognition() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        MainWindow window;
        QVERIFY(!window.findChild<QPushButton *>("pushButton")->isEnabled());
        QVERIFY(!window.findChild<QPushButton *>("pushButton_2")->isEnabled());
    }

    void malformedRecognitionVectorKeepsRecognitionDisabled() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "2\n30 1 2\n"));
        QVERIFY(writeFile("toRecognize.dat", "3\ninvalid\n"));
        MainWindow window;
        window.findChild<QPushButton *>("pushButton")->click();
        QVERIFY(!window.findChild<QPushButton *>("pushButton_2")->isEnabled());
    }

    void impossibleTrafficFeaturesKeepRecognitionDisabled() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "8\n#window 20\n0 28 1 0 0 0 100 20 0\n"));
        QVERIFY(writeFile("toRecognize.dat", "28 1 0 0 0 100 20 1\n"));
        MainWindow window;
        window.findChild<QPushButton *>("pushButton")->click();
        QVERIFY(!window.findChild<QPushButton *>("pushButton_2")->isEnabled());
    }

    void trainingAndRecognitionPopulateTheGridAndWinnerPanel() {
        std::srand(1729);
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "1\n25 0.25\n"));
        QVERIFY(writeFile("toRecognize.dat", "0,25\n"));

        MainWindow window;
        auto *grid = window.findChild<QTableWidget *>("table");
        auto *initial = window.findChild<QListWidget *>("listWidget");
        auto *trained = window.findChild<QListWidget *>("listWidget_2");
        auto *result = window.findChild<QListWidget *>("listWidget_3");
        QVERIFY(grid && initial && trained && result);
        QCOMPARE(grid->rowCount(), 15);
        QCOMPARE(grid->columnCount(), 15);
        QCOMPARE(initial->count(), 225);

        QVERIFY(!window.findChild<QPushButton *>("pushButton_2")->isEnabled());
        window.findChild<QPushButton *>("pushButton")->click();
        QVERIFY(window.findChild<QPushButton *>("pushButton_2")->isEnabled());
        QCOMPARE(trained->count(), 225);
        window.findChild<QPushButton *>("pushButton_2")->click();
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
        QVERIFY(QMetaObject::invokeMethod(&window, "on_table_cellClicked",
                                          Q_ARG(int, winner->row()),
                                          Q_ARG(int, winner->column())));
        QCOMPARE(result->item(1)->text(), QString("Anomaly = 25"));
        QVERIFY(std::abs(details.toDouble() - 25.) < .01);

        const auto learned = trained->item(0)->text();
        window.findChild<QPushButton *>("pushButton")->click();
        QCOMPARE(trained->item(0)->text(), learned);
        QCOMPARE(result->count(), 0);
        QVERIFY(grid->findItems("w", Qt::MatchExactly).isEmpty());
    }

    void demonstratorAndAdsScoreTheSameHeldOutVectorWithWindowMetadata() {
        TemporaryWorkingDirectory directory;
        QVERIFY(directory.enter());
        QVERIFY(writeFile("flow.samples", "8\n#window 40\n0 28 1 0 0 0 100 40 0\n"
                                             "80 40 10 0 100 3 0 40 0\n"));
        QVERIFY(writeFile("ads.settings", "som_iterations=40\nsom_radius=3\nsom_rate=.3\n"));
        QVERIFY(writeFile("toRecognize.dat", "1500 1 0 0 0 100 0 0\n"));
        SampleSom input(8);
        const double values[]{1500, 1, 0, 0, 0, 100, 0, 0};
        QVERIFY(input.setKoeffs(values, 8));
        PacksReceiver ads;
        const auto expected = ads.flowModel()->score(&input);
        MainWindow demo;
        demo.findChild<QPushButton *>("pushButton")->click();
        demo.findChild<QPushButton *>("pushButton_2")->click();
        auto *result = demo.findChild<QListWidget *>("listWidget_3");
        QCOMPARE(result->item(1)->text(), "Anomaly = " + QString::number(expected));
    }
};

QTEST_MAIN(SomWindowTest)
#include "test_som_window.moc"
