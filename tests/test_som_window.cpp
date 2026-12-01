#include "SOM/mainwindow.h"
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
        QCOMPARE(result->item(1)->text(), "Anomaly = " + details);
    }
};

QTEST_MAIN(SomWindowTest)
#include "test_som_window.moc"
