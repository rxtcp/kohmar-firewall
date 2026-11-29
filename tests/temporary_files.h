#ifndef TESTS_TEMPORARY_FILES_H
#define TESTS_TEMPORARY_FILES_H

#include <QDir>
#include <QFile>
#include <QTemporaryDir>

class TemporaryWorkingDirectory {
public:
    ~TemporaryWorkingDirectory() { QDir::setCurrent(previous); }

    bool enter(const QString &relative = QStringLiteral(".")) const {
        return directory.isValid() && QDir(directory.path()).mkpath(relative)
               && QDir::setCurrent(directory.filePath(relative));
    }

private:
    QTemporaryDir directory;
    QString previous = QDir::currentPath();
};

inline bool writeFile(const QString &path, const QByteArray &contents) {
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size()
           && file.flush();
}

inline QByteArray readFile(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray();
}

#endif
