#include <QApplication>
#include <QElapsedTimer>
#include <QMainWindow>
#include <QPushButton>
#include <QTableWidget>
#include <QThread>
#include <QScrollArea>
#include <algorithm>

#ifdef KOHMAR_ADS_STARTUP
#include "KernelAbi/ads_abi.h"
#include "ADS/widgets/settings/ads_settings_dialog.h"
#include "ADS/widgets/experiments/experiments_window.h"
#include "ADS/widgets/training/learning_flow_dialog.h"
#include "ADS/widgets/training/learning_tcp_dialog.h"
#include "ADS/widgets/rules/rulesform.h"
#include "temporary_files.h"

#include <QAction>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileInfo>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPixmap>
#include <QPushButton>
#include <QRadioButton>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTimer>
#include <QTemporaryDir>
#include <csignal>
#include <cstdarg>
#include <cstring>
#include <fcntl.h>
#include <functional>
#endif

#include <cerrno>
#include <cstdio>
#include <sys/socket.h>

namespace {
#ifdef KOHMAR_ADS_STARTUP

template <typename Dialog, typename Trigger, typename Visit>
bool visitModal(Trigger trigger, Visit visit) {
    bool visited = false;
    QTimer timer;
    timer.setSingleShot(true);
    QObject::connect(&timer, &QTimer::timeout, [&] {
        auto *modal = QApplication::activeModalWidget();
        if (auto *dialog = qobject_cast<Dialog *>(modal))
            visited = visit(*dialog);
        else if (auto *unexpected = qobject_cast<QDialog *>(modal))
            unexpected->reject();
    });
    timer.start(0);
    trigger();
    return visited;
}

bool waitFor(const std::function<bool()> &condition) {
    QElapsedTimer timer;
    timer.start();
    do {
        QApplication::processEvents();
        if (condition())
            return true;
        QThread::msleep(5);
    } while (timer.elapsed() < 2000);
    return false;
}

bool cancelFromExperiments(experiments::ExperimentsWindow &window, bool checkPackagedResources) {
    QTemporaryDir directory;
    if (!directory.isValid())
        return false;
    const auto evaluator = directory.filePath("evaluator");
    QFile script(evaluator);
    if (!script.open(QIODevice::WriteOnly))
        return false;
    script.write(
        "#!/bin/sh\ntrap 'echo got-SIGTERM; exit 1' TERM\necho ready\nwhile :; do sleep .05; done\n");
    script.close();
    if (!script.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner))
        return false;
    auto *profile = window.findChild<QLineEdit *>("experimentProfile");
    const auto scripts = window.findChild<QLineEdit *>("experimentScripts")->text();
    const auto tool = window.findChild<QLineEdit *>("experimentEvaluator")->text();
    if (checkPackagedResources &&
        (!QDir(profile->text()).exists("flow.samples") || !QDir(scripts).exists("dataset_evaluation.py") ||
         (QFileInfo::exists(QDir(QCoreApplication::applicationDirPath()).filePath("ads_eval")) &&
          !QFileInfo(tool).isExecutable())))
        return false;
    profile->setText(directory.path());
    window.findChild<QLineEdit *>("experimentEvaluator")->setText(evaluator);
    window.findChild<QLineEdit *>("experimentPcap")->setText(evaluator);
    window.findChild<QLineEdit *>("experimentWorkspace")->setText(directory.path());
    window.findChild<QPushButton *>("runPcap")->click();
    const auto diagnostic = [&directory] {
        const QDir runs(directory.path());
        const auto files = runs.entryList({"*.log"}, QDir::Files);
        return files.isEmpty() ? QByteArray{} : readFile(runs.filePath(files.front()));
    };
    if (!waitFor([&] { return diagnostic().contains("ready"); }))
        return false;
    window.findChild<QPushButton *>("cancelExperiment")->click();
    return waitFor([&] {
        return diagnostic().contains("got-SIGTERM") &&
               window.findChild<QLabel *>("experimentStatus")->text().startsWith("Interrupted");
    });
}

bool exerciseAdsWindow(QMainWindow &window, QTableWidget &som) {
    auto *settings = window.findChild<QAction *>("actionSettings");
    auto *about = window.findChild<QAction *>("about");
    auto *rules = window.findChild<QAction *>("rules");
    auto *tcp = window.findChild<QAction *>("actionTCP");
    auto *flow = window.findChild<QAction *>("actionFlow");
    auto *experimentAction = window.findChild<QAction *>("actionExperiments");
    if (!settings || !about || !rules || !tcp || !flow || !experimentAction)
        return false;
    experimentAction->trigger();
    auto *screen = window.findChild<experiments::ExperimentsWindow *>();
    if (!screen || !screen->isVisible() || !cancelFromExperiments(*screen, false))
        return false;
    screen->close();

    const auto settingsFile = QFileInfo::exists("ads.settings")
                                  ? QStringLiteral("ads.settings")
                                  : QDir(QStandardPaths::writableLocation(QStandardPaths::AppDataLocation))
                                        .filePath("ads.settings");
    const auto previousSettings = readFile(settingsFile);
    const bool cancelled = visitModal<AdsSettingsDialog>([&] { settings->trigger(); },
        [](AdsSettingsDialog &dialog) {
            dialog.findChild<QSpinBox *>("spinBoxDepth")->setValue(5);
            dialog.findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Cancel)->click();
            return true;
        });
    if (!cancelled || readFile(settingsFile) != previousSettings)
        return false;

    const bool saved = visitModal<AdsSettingsDialog>([&] { settings->trigger(); },
        [](AdsSettingsDialog &dialog) {
            auto *depth = dialog.findChild<QSpinBox *>("spinBoxDepth");
            const bool originalValue = depth->value() == 3;
            depth->setValue(5);
            dialog.findChild<QSpinBox *>("spinBoxAnomalyThr")->setValue(56);
            dialog.findChild<QSpinBox *>("spinBoxFlowAnomTh")->setValue(37);
            dialog.findChild<QSpinBox *>("spinBoxStreamSize")->setValue(80);
            dialog.findChild<QCheckBox *>("checkBoxTCPGenRule")->setChecked(true);
            dialog.findChild<QCheckBox *>("checkBoxGenRuleFlow")->setChecked(true);
            dialog.findChild<QRadioButton *>("radioButtonBlockInc")->setChecked(true);
            dialog.findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Ok)->click();
            return originalValue;
        });
    if (!saved)
        return false;
    QElapsedTimer applying;
    applying.start();
    while (!settings->isEnabled() && applying.elapsed() < 2000) {
        QApplication::processEvents();
        QThread::msleep(1);
    }
    if (!settings->isEnabled() || !readFile(settingsFile).contains("tcp_anomaly_depth=5\n"))
        return false;

    if (!visitModal<LearningTcpDialog>([&] { tcp->trigger(); }, [](LearningTcpDialog &dialog) {
            auto *close = dialog.findChild<QPushButton *>("pushButton_3");
            close->click();
            return true;
        }))
        return false;
    if (!visitModal<LearningFlowDialog>([&] { flow->trigger(); }, [](LearningFlowDialog &dialog) {
            auto *close = dialog.findChild<QPushButton *>("pushButton_4");
            close->click();
            return true;
        }))
        return false;

    if (!visitModal<QMessageBox>([&] { about->trigger(); }, [](QMessageBox &box) {
            const bool expected = box.text().contains("ADS for network traffic");
            box.accept();
            return expected;
        }))
        return false;
    if (!visitModal<QMessageBox>([&] { emit som.cellClicked(0, 0); }, [](QMessageBox &box) {
            const auto text = box.text();
            box.accept();
            return text.contains("Anomaly : ") && text.contains("Vector blurred: ");
        }))
        return false;

    rules->trigger();
    for (auto *widget : QApplication::topLevelWidgets()) {
        if (auto *form = qobject_cast<RulesForm *>(widget)) {
            const bool visible = form->isVisible();
            form->close();
            return visible;
        }
    }
    return false;
}
#endif
}

#ifdef KOHMAR_ADS_STARTUP
extern "C" int __real__ZN12QApplication4execEv();
#endif

extern "C" int __wrap__ZN12QApplication4execEv() {
#ifdef KOHMAR_ADS_STARTUP
    if (QCoreApplication::arguments().contains("--experiments")) {
        for (auto *widget : QApplication::topLevelWidgets()) {
            if (auto *screen = qobject_cast<experiments::ExperimentsWindow *>(widget))
                return screen->isVisible() && cancelFromExperiments(*screen, true) ? 0 : 1;
        }
        return 1;
    }
#endif
    QElapsedTimer startup;
    startup.start();
    do {
        QApplication::processEvents();
        QThread::msleep(1);
        const auto windows = QApplication::topLevelWidgets();
        if (std::any_of(windows.cbegin(), windows.cend(), [](QWidget *widget) {
                auto *window = qobject_cast<QMainWindow *>(widget);
                if (!window || !window->isVisible())
                    return false;
#ifdef KOHMAR_ADS_STARTUP
                return true;
#else
                auto *train = window->findChild<QPushButton *>("trainButton");
                return train && train->isEnabled();
#endif
            }))
            break;
    } while (startup.elapsed() < 4000);
    for (QWidget *widget : QApplication::topLevelWidgets()) {
        auto *window = qobject_cast<QMainWindow *>(widget);
        if (!window || !window->isVisible())
            continue;
        auto *table = window->findChild<QTableWidget *>(KOHMAR_STARTUP_GRID);
        if (!table || table->rowCount() != 15 || table->columnCount() != 15)
            continue;
#ifdef KOHMAR_ADS_STARTUP
        if (window->windowIcon().pixmap(16).isNull())
            continue;
        window->resize(580, 420);
        QApplication::processEvents();
        auto *scroll = qobject_cast<QScrollArea *>(window->centralWidget());
        if (!scroll || !scroll->widget() || scroll->viewport()->width() >= scroll->widget()->width() ||
            !exerciseAdsWindow(*window, *table))
            continue;
#else
        auto *train = window->findChild<QPushButton *>("trainButton");
        if (!train || !train->isEnabled())
            continue;
#endif
        std::puts("visible main window with 15x15 SOM grid");
#ifdef KOHMAR_ADS_STARTUP
        // A stop request must leave the real event loop through normal shutdown.
        QTimer::singleShot(0, [] { std::raise(SIGTERM); });
        QTimer::singleShot(2000, [] { QApplication::exit(2); });
        return __real__ZN12QApplication4execEv();
#else
        return 0;
#endif
    }

    std::fputs("expected a visible main window with a 15x15 SOM grid\n", stderr);
    return 1;
}

#ifdef KOHMAR_ADS_STARTUP
extern "C" int __real_open(const char *, int, ...);
extern "C" int __wrap_open(const char *path, int flags, ...) {
    if (std::strcmp(path, ADS_CAPTURE_DEVICE) == 0) {
        errno = ENOENT;
        return -1;
    }
    if (!(flags & O_CREAT))
        return __real_open(path, flags);
    va_list arguments;
    va_start(arguments, flags);
    const auto mode = va_arg(arguments, mode_t);
    va_end(arguments);
    return __real_open(path, flags, mode);
}

extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int domain, int type, int protocol) {
    if (domain == AF_NETLINK) {
        errno = EPROTONOSUPPORT;
        return -1;
    }
    return __real_socket(domain, type, protocol);
}
#endif
