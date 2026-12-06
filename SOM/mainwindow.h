#ifndef SOM_MAIN_WINDOW_H
#define SOM_MAIN_WINDOW_H

#include "som_demo_session.h"
#include "../Common/utils/background_task.h"

#include <QMainWindow>
#include <memory>

namespace Ui {
class MainWindow;
}

class MainWindow : public QMainWindow {
  Q_OBJECT

public:
  explicit MainWindow(QWidget *parent = nullptr);
  ~MainWindow() override;

private slots:
  void on_trainButton_clicked();
  void on_somGrid_cellClicked(int row, int column);
  void on_somGrid_cellActivated(int row, int column);
  void on_recognizeButton_clicked();

private:
  void showLoadedModel(const SomDemoSession::LoadResult &loaded);
  void showTrainedModel();
  std::unique_ptr<Ui::MainWindow> ui;
  SomDemoSession session;
  std::atomic_bool stopping{false};
  BackgroundTask operation;
};

#endif
