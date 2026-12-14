#include "path_dialog.h"

#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QPointer>
#include <QScopeGuard>

namespace experiments {
QString choosePath(QWidget *parent, const QString &title, const QString &initialPath,
                   QFileDialog::FileMode mode, const QString &filter) {
  QPointer<QFileDialog> dialog;
  const auto destroy = qScopeGuard([&dialog] { delete dialog.data(); });
  {
    // Qt can create the platform helper in the constructor, before it applies dialog options.
    constexpr auto attribute = Qt::AA_DontUseNativeDialogs;
    const bool previous = QCoreApplication::testAttribute(attribute);
    const auto restore = qScopeGuard([previous] { QCoreApplication::setAttribute(attribute, previous); });
    QCoreApplication::setAttribute(attribute);
    dialog = new QFileDialog(parent);
    dialog->setOption(QFileDialog::DontUseNativeDialog);
  }

  dialog->setWindowTitle(title);
  dialog->setFileMode(mode);
  if (mode == QFileDialog::AnyFile)
    dialog->setAcceptMode(QFileDialog::AcceptSave);
  if (mode == QFileDialog::Directory)
    dialog->setOption(QFileDialog::ShowDirsOnly);
  if (!filter.isEmpty())
    dialog->setNameFilter(filter);
  if (!initialPath.isEmpty()) {
    const QFileInfo initial(initialPath);
    if (initial.isDir()) {
      dialog->setDirectory(initial.absoluteFilePath());
    } else {
      const auto directory = initial.absoluteDir();
      if (directory.exists())
        dialog->setDirectory(directory);
      if (mode != QFileDialog::Directory)
        dialog->selectFile(initial.fileName());
    }
  }
  const int result = dialog->exec();
  return dialog && result == QDialog::Accepted ? dialog->selectedFiles().value(0) : QString{};
}
} // namespace experiments
