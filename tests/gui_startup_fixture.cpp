#include <QApplication>
#include <QMainWindow>
#include <QTableWidget>
#include <QThread>

#ifdef KOHMAR_ADS_STARTUP
#include "ADS/ads_settings_dialog.h"
#include "ADS/learning_flow_dialog.h"
#include "ADS/learning_tcp_dialog.h"
#include "ADS/rulesform.h"
#include "temporary_files.h"

#include <QAction>
#include <QCheckBox>
#include <QDialogButtonBox>
#include <QMessageBox>
#include <QPushButton>
#include <QRadioButton>
#include <QSpinBox>
#include <QTimer>
#endif

#include <cstdio>
#include <sys/socket.h>

namespace {
#ifdef KOHMAR_ADS_STARTUP
int requestedReaderStarts = 0;
constexpr int netlinkDescriptor = 431;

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

bool exerciseAdsWindow(QMainWindow &window, QTableWidget &som) {
    auto *settings = window.findChild<QAction *>("actionSettings");
    auto *about = window.findChild<QAction *>("about");
    auto *rules = window.findChild<QAction *>("rules");
    auto *tcp = window.findChild<QAction *>("actionTCP");
    auto *flow = window.findChild<QAction *>("actionFlow");
    if (!settings || !about || !rules || !tcp || !flow)
        return false;

    const auto previousSettings = readFile("ads.settings");
    const bool cancelled = visitModal<AdsSettingsDialog>([&] { settings->trigger(); },
        [](AdsSettingsDialog &dialog) {
            dialog.findChild<QSpinBox *>("spinBoxDepth")->setValue(5);
            dialog.findChild<QDialogButtonBox *>("buttonBox")->button(QDialogButtonBox::Cancel)->click();
            return true;
        });
    if (!cancelled || readFile("ads.settings") != previousSettings)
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

extern "C" int __wrap__ZN12QApplication4execEv() {
    for (QWidget *widget : QApplication::topLevelWidgets()) {
        auto *window = qobject_cast<QMainWindow *>(widget);
        if (!window || !window->isVisible())
            continue;
        auto *table = window->findChild<QTableWidget *>(KOHMAR_STARTUP_GRID);
        if (!table || table->rowCount() != 15 || table->columnCount() != 15)
            continue;
#ifdef KOHMAR_ADS_STARTUP
        if (requestedReaderStarts != 2 || window->windowFlags().testFlag(Qt::WindowMaximizeButtonHint)
            || !exerciseAdsWindow(*window, *table))
            continue;
#endif
        std::puts("visible main window with 15x15 SOM grid");
        return 0;
    }

    std::fputs("expected a visible main window with a 15x15 SOM grid\n", stderr);
    return 1;
}

#ifdef KOHMAR_ADS_STARTUP
extern "C" void __wrap__ZN7QThread5startENS_8PriorityE(QThread *, QThread::Priority) {
    ++requestedReaderStarts;
}

extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int domain, int type, int protocol) {
    if (domain == AF_NETLINK)
        return netlinkDescriptor;
    return __real_socket(domain, type, protocol);
}

extern "C" int __real_bind(int, const sockaddr *, socklen_t);
extern "C" int __wrap_bind(int fd, const sockaddr *address, socklen_t length) {
    if (fd == netlinkDescriptor)
        return 0;
    return __real_bind(fd, address, length);
}
#endif
