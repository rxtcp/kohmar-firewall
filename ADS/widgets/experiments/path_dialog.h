#ifndef ADS_EXPERIMENT_PATH_DIALOG_H
#define ADS_EXPERIMENT_PATH_DIALOG_H

#include <QFileDialog>

namespace experiments {
QString choosePath(QWidget *parent, const QString &title, const QString &initialPath = {},
                   QFileDialog::FileMode mode = QFileDialog::ExistingFile, const QString &filter = {});
}

#endif
