# Проверки миграции на веб-интерфейс

## Запуск стенда из CLion

[Инструкция запуска и остановки](WEB-OPERATIONS.md#локальный-стенд-в-clion)

CLion загрузил конфигурации `Kohmar Firewall` и `Kohmar Firewall Stop`.
В профиле Debug цель `kohmar_session` собрала три исполняемых файла устройства.
При запуске обеих конфигураций с подставными командами Docker, Polkit и браузера
проверены каталог сборки, открытие HTTPS после старта Compose, запуск устройства
и ожидание его остановки перед снятием контейнеров.

В отдельном прогоне из CLion запущен режим `web` с настоящими Docker и PostgreSQL.
Модуль ядра и `adsd` из сборки CLion работали в одноразовой ВМ QEMU. Проверены
вход оператора с проверкой локального сертификата, связь с устройством и активный
захват в Chrome. При закрытии управляющего канала служба завершилась до выгрузки
модуля. Повторный `stop.sh device` прошёл. После остановки веба через CLion
оба тома временного проекта сохранились. По окончании проверки тестовые данные удалены.

| Команда | Результат |
| --- | --- |
| `cmake --build build/device --target kohmar_session --parallel 3` | Сборка из `ADS/` успешна. В локальном SDK потребовалась обёртка GCC с путём к системным заголовкам |
| `ctest --test-dir build/device -R '^test_(project_lifecycle\|lab_session)$' --output-on-failure` | 2/2, включая остановку при подготовке общего стенда и отказ в авторизации |
| `ctest --test-dir build/qt6-only-root --no-tests=error --output-on-failure --parallel 2` | 54/54, включая проверку установки |
| `python3 web/tests/test_docker.py` | HTTPS, mTLS, перенос данных, порядок команд, три режима экспериментов, повторный запуск |
| `npm test` из `web/frontend` с Chrome, `ads_eval` и `test_device_link` | 14/14 |

Для ручной проверки графического запроса Polkit и кнопки **Stop** запустите
**Kohmar Firewall** на стенде с графической сессией, подтвердите запрос, дождитесь
активного захвата и нажмите **Stop** один раз. В этом прогоне проверены обработка
SIGINT, SIGTERM и закрытия канала, а также отдельная конфигурация остановки.

## Переход на Qt 6

Для устройства, файлового вычислителя и тестов CMake требует Qt 6. При сборке
из корня и из `ADS/` параметр выбора версии больше не нужен. Если в старом каталоге явно выбрана
Qt 5, создайте новый каталог по [инструкции сборки](BUILDING.md#build-and-install-ads).
В CI оба компилятора, санитайзеры и проверка покрытия используют Qt 6.

До изменения проверка архитектуры принимала одновременную зависимость от
`Qt5::Core` и `Qt6::Core`. Добавленная регрессия в `test_architecture_rejections`
воспроизвела ошибку. Теперь проверка различает цели по полному имени.
`test_installed_products` отклонил предыдущую установку с библиотеками Qt 5.
Без доступной Qt 6 конфигурация устройства завершается ошибкой даже при наличии
более старого SDK. В чистой сборке с обоими SDK каталог Qt 5 стоял первым
в `CMAKE_PREFIX_PATH`. CMake выбрал Qt 6.11.2.

Сборки через `cmake -S .` и `cmake -S ADS` прошли по 53 теста из 53, включая
архитектурные проверки и установку. Для обеих сборок подтверждено по 159 команд
компиляции ISO C++23. В новом префиксе `ldd`
показал Qt 6 Core, Network и Sql у `ADS` и `adsd`, только Qt 6 Core у `ads_eval`,
`pst_demo` и `som_demo`. Контроллер `ads_drvctl` собран без зависимости от Qt
через CMake, Make и `qmake6`. В профиле `KOHMAR_BUILD_QT=OFF` прошёл `test_drvctl`.

| Проверка на Qt 6.11.2 | Результат |
| --- | --- |
| `python3 tests/run_branch_coverage.py build/web-final-coverage` | 51/51, 4311 из 5293 ветвей (81,45%) при пороге 80% |
| ASan и UBSan | 50/50. При параллельной компиляции `test_ads_models` превысил 20 секунд. В повторном полном прогоне он занял 4,73 секунды с прежним лимитом |
| TSan с `--repeat until-fail:5` | 80/80, включая пять запусков `test_device_link`, без предупреждений |
| `python3 web/tests/test_docker.py` | Пересборка `ads_eval`, HTTPS и mTLS, перенос данных, порядок команд, три режима Experiments и сохранность данных при пересоздании контейнеров |

Ruff, проверка обоих файлов workflow и `git diff --check` прошли. Для
clang-tidy и Clazy сверены команды с предыдущим успешным прогоном на Qt 6.
Все 159 команд совпали, исходники C++ остались прежними. Повторный запуск
анализаторов и удалённый запуск GitHub Actions не выполнялись.

Ниже приведены исторические замеры до перехода на единственную версию Qt.

## Покрытие ветвей и проверка фоновых задач

Основной прогон CTest под Clang 23.1.6 охватил **4311 из 5293 ветвей (81,45%)**
как на Qt 5.15.18, так и на Qt 6.11.2. Перед изменениями на Qt 6 он охватывал
3926 из 5271 (74,48%). Порог 80%, набор компонентов и правила подсчёта сохранены.
Для каждой версии Qt использованы только свежие профили 51 теста CTest за один
запуск. На Qt 6 повторный замер дал такой же результат.

```sh
cmake --preset coverage -B build/web-final-coverage
cmake --build build/web-final-coverage -j1
python3 tests/run_branch_coverage.py build/web-final-coverage
```

Для воспроизведения выберите Clang и соответствующие инструменты LLVM по
[инструкции профиля coverage](BUILDING.md#code-quality-checks).
Локально заданы пути к компилятору и SDK каждой версии Qt. В каждом каталоге
сборки отчёты находятся в `branch-coverage/html/index.html` и `branch-coverage/coverage.json`.

Добавлены проверки восстановления журнала, применения и отклонения команд,
смены версии политики, DNS, настройки моделей, подтверждений mTLS, потери ответа
Netlink и отката транзакций SQLite. Отдельно проверены повторный запуск
фоновой задачи после ошибки, уничтожение получателя и отзыв правила до
получения подтверждения при наличии следующего правила в очереди.

| Исходник | Покрыто до изменений | Покрыто после изменений на Qt 6 |
| --- | ---: | ---: |
| `ADS/daemon/device_commands.cpp` | 209 | 395 из 448 |
| `ADS/daemon/device_client.cpp` | 0 | 57 из 66 |
| `Policy/adapters/sqlite/dbmanager.cpp` | 404 | 452 из 548 |
| `Policy/adapters/netlink/netlinkmanager.cpp` | 205 | 237 из 273 |

До исправления на Qt 6.11.2 TSan прерывался в `sanitizer_thread_registry.cpp:186`,
а на Qt 5.15.18 сообщал о конфликте `QWaitCondition::~QWaitCondition()` и
`QWaitCondition::wakeAll()`. Оба случая воспроизводились на двух пустых
`QThread`. Теперь фоновая задача использует `std::jthread`. Владелец получает
уведомление через `eventfd` и `QSocketNotifier`, дожидается завершения через
`join()` и читает результат. При отзыве правила служба учитывает, что уведомления
могут обрабатываться в любом порядке.

`test_device_link` включён в сборку и фильтр профиля TSan. Для Qt Test используется
существующий запуск под GDB, тайм-аут контролирует CTest. В профиле действует
`TSAN_OPTIONS=halt_on_error=1`. Подавления предупреждений не добавлялись.
[Команды для отдельного запуска](../tests/README.md#тесты-текущего-поведения).

В сборках Qt 5.15.18 и Qt 6.11.2 выполнены `cmake --build`, установка в новые
префиксы и `ctest --output-on-failure --no-tests=error`. В каждой сборке прошли
53 теста из 53. `tools/check_cxx_standard.py` проверил по 159 команд компиляции
ISO C++23. Установленные `ADS`, `adsd`, `ads_eval` и `som_demo` проверены через
`ldd`. Зависимости от Qt Gui и Widgets отсутствуют.

Контроллер отдельно собран через CMake с `-DKOHMAR_BUILD_QT=OFF` и
`-DBUILD_TESTING=ON`. Прошёл `test_drvctl`. Также проверены сборки Make
и qmake в отдельных каталогах. Проверка ISO C++23 охватила 13 команд
компиляции для CMake с тестом и по шесть команд для Make и qmake.

В итоговом прогоне TSan на каждой версии Qt прошли 16 тестов по пять раз,
всего 160 запусков без предупреждений. В том числе `test_device_link` прошёл
по пять раз на каждой версии. В одном из предыдущих прогонов Qt 5 при параллельной
сборке двух других профилей `test_receiver` и `test_receiver_capture` превысили
тайм-аут. При повторении всего набора лимиты остались прежними.

```sh
for build in build/review-tsan5 build/review-tsan; do
    TSAN_OPTIONS=halt_on_error=1 ctest --test-dir "$build" \
        -R '^test_(device_link|receiver(_capture|_tcp|_ring_.*)?)$' -LE '^kernel$' \
        --no-tests=error --output-on-failure --repeat until-fail:5
done
```

В профиле ASan и UBSan команда
`ctest --test-dir build/web-final-asan -LE '^kernel$' --output-on-failure --no-tests=error -j1`
выполнила все 50 тестов успешно. В изолированной ВМ x86-64 с чистой установкой
Qt 6 проверка `tests/test_adsd_vm.py` подтвердила блокировку трафика автоматическим
правилом и штатную остановку `adsd`.

В `web/server` команда `./gradlew --offline --max-workers=2 check bootJar --rerun-tasks`
выполнила 20 тестов Java без пропусков, проверки Checkstyle и сборку сервера.
В `web/frontend` выполнены `npm ci --offline --cache ../../build/web-toolchain/npm --no-audit`,
`npm run build` и `npm test`. Прошли все 14 сценариев Playwright в Chrome с
`test_device_link` и `ads_eval` из сборки Qt 6. Команда `python3 web/tests/test_docker.py`
проверила HTTPS, mTLS, импорт прежних данных, порядок команд, три режима Experiments
и сохранность данных после пересоздания контейнеров.

Команда `python3 tools/check_cpp.py build/branches-quality --jobs 1 --clazy <путь-к-clazy-standalone>`
завершилась с нулём предупреждений clang-tidy и Clazy. Для локального SDK использована
копия базы команд компиляции Qt 6 с явными путями к GCC и системным заголовкам.
Отдельный запуск `clang-tidy -p build/branches-quality` по пяти изменённым файлам
тестов C++ также прошёл без предупреждений. Проверены изменённые строки C++ через
clang-format, скрипты через Ruff и ShellCheck, синтаксис двух workflow и пресетов
CMake, а также `git diff --check`.

## Повторная проверка после ревью

Далее сохранены замеры до расширения набора CTest и замены механизма фоновых задач.
Веб-проверки относятся к версии на Java 25 и PostgreSQL.

| Группа | Воспроизведение и результат |
| --- | --- |
| Файлы и метаданные Experiments | `ExperimentRecoveryTest` проверяет отказ PostgreSQL при создании и повторе, восстановление после разрыва между коммитом и переименованием, повтор записи итогового статуса и восстановление результата до обработки прерванных заданий |
| Отзыв и коррекция | В `test_device_link` фикстура Netlink теряет подтверждения удаления. После открытия журнала и успешного чтения правил обе команды завершаются без повторной отправки удаления |
| Устройство и очередь команд | `TelemetryTest` и `CommandQueueTest` проверяют старый снимок, смену запуска, совместимость с v1, недоступный журнал, устройство только с телеметрией и конкурентный повтор команды с явными пустыми полями |
| Браузер | В Playwright проверены перезапуск Spring с открытой вкладкой, восстановление UUID после потери ответа, повтор после фиксации команды, границы 24/25/256/257 файлов, переключение задания и запоздавший ответ |
| Архитектура | `ArchitectureTests` анализирует зависимости скомпилированных классов через `jdeps`. Предметный слой изолирован от Spring и Jackson. Сервисы используют порты для PostgreSQL, файлов и процессов. Импорт прежних записей выполняется одной транзакцией |

Для повторения используйте [команды веб-проверок](../tests/README.md#браузер-и-сервер)
и [инструкцию запуска](WEB-OPERATIONS.md). При локальной проверке выполнялись
`./gradlew --offline --max-workers=2 check bootJar` из `web/server`,
`npm ci`, `npm run build` и `npm test` из `web/frontend`, а также
`python3 web/tests/test_docker.py` из корня. Прошли 20 тестов Java и 14 сценариев
Playwright. В Docker проверены перенос данных из предыдущей установки, mTLS,
порядок команд, три режима расчёта и сохранность данных при пересоздании контейнеров.
При повторной сборке BuildKit взял слой `resolveContainerDependencies` из кеша.

Сборки Qt 5 и Qt 6 прошли по 51 тесту CTest. В обоих профилях
`tools/check_cxx_standard.py` проверил по 155 команд компиляции. При запуске
с чистым префиксом Qt 6 в одноразовой ВМ x86-64 с отключённой сетью
`tests/test_adsd_vm.py` подтвердил блокировку и штатную остановку службы.

Команда `python3 tools/check_cpp.py build/review-quality --jobs 3 --clazy <путь-к-clazy-standalone>`
завершилась без предупреждений на LLVM 23.1.6 и Clazy 1.17. Для локального SDK использована
копия `compile_commands.json` сборки Qt 6 с явными путями к GCC и системным заголовкам.
Проверены форматирование затронутых файлов C++, четыре shell-скрипта через ShellCheck
и `ruff check tests tools web/tests`.

Проверки с санитайзерами выполнялись без загрузки модуля на основной системе.

| Команда | Результат |
| --- | --- |
| `ctest --test-dir build/web-final-asan -LE '^kernel$' --output-on-failure --no-tests=error -j1` | Все 48 тестов ASan и UBSan прошли |
| `ctest --test-dir build/review-tsan -R '^test_receiver(_capture\|_tcp\|_ring_.*)?$' -LE '^kernel$' --no-tests=error --output-on-failure --repeat until-fail:5` | Все 15 сценариев TSan прошли по пять раз |

В профиле Clang 23 команда `python3 tests/run_branch_coverage.py build/web-final-coverage`
выполнила 49 тестов. Результат составил 3926 из 5271 ветви (74,48%). После добавления
профилей `test_device_link` из Playwright охвачено 4008 ветвей (76,04%). Для
порога 80% в том совмещённом отчёте не хватало 209 ветвей. Порог не менялся.

## Исходный снимок

Ревизия `cd4c4bd9538040fa760cc14274637e31c2291b55`, локальная `main` была на один
коммит впереди `origin/main`. Единственным входным изменением был неотслеживаемый
`docs/WEB-MIGRATION-PLAN.md`. Снимок неизменённого дерева, состояние Git и журналы лежат
в `build/web-migration-reference/`. Среда Fedora Linux `7.3.6-300.fc45.x86_64`,
x86-64 с размером страницы 4096, GCC 16.2.1, Qt 6.11.2. Qt SDK найден в существующем
локальном sysroot.

Две ссылки в исходном плане указывают на удалённые при миграции файлы.
Исторические версии доступны через `git show cd4c4bd:ADS/widgets/main.cpp`
и `git show cd4c4bd:ADS/cmake/WidgetTargets.cmake`.

| Десктопный сценарий | Операция или инструмент | Сценарий приёмки |
| --- | --- | --- |
| Запуск ADS и остановка захвата | `prepareAdsApplication`, `startCapture`, `startMonitoring`, `stop` | `test_adsd_startup`, `test_adsd_install`, `test_project_lifecycle`, `test_adsd_vm` |
| Загрузка и проверка политики | Флаги `ADS --initialize-policy`, `--check-policy` и `--load-policy` | `test_policy_cli`, `test_drvctl`, `test_adsd_vm` |
| Желаемая политика, DNS, приоритеты, фильтрация, автоматические правила | `submitPolicyChange`, `synchronizePolicy`, `setFiltering`, `automaticPolicy` | Браузер «Политика», `test_policy_operations`, `test_headless_client`, `test_device_link` |
| Оценки, история PST/SOM, ложная тревога | `detectorScore`, `detectorAlert`, `correct` | Браузер «Захват и тревоги», утверждённое и отозванное правило в Qt-фикстурах |
| Настройки и запись выборок | `settings`, `tcpTraining`, `flowTraining` | Браузер «Настройки и обучение», прикладные сценарии `test_headless_client` |
| Карта модели и веса ячейки | `somMap`, `somCell` | Браузер «SOM», `test_headless_client` |
| Самостоятельный SOM, исходные и обученные веса, распознавание вектора | `SomDemoSession`, `som_demo` | `test_som_demo`, тесты `som_model` |
| Экспорт PST | `pst_demo` | `test_pst_cli` |
| Один PCAP, шкала, оценки и пакеты | `ads_eval score --packets` | Playwright `experiments.spec.ts`, `test_ads_eval` и `test_eval_parity` |
| Разметка и переходы из матрицы | `ads_eval score`, `dataset_evaluation.py` | Playwright и `test_dataset_evaluation` |
| Файловые повторы и отчёт живого тракта | `benchmark_pcap.py`, импорт JSONL | Playwright, `test_capture_application_stand` |

Исходные CMake-профили собраны с `-DBUILD_TESTING=ON -DKOHMAR_BUILD_EVAL=ON`, отдельно
с `-DKOHMAR_BUILD_WIDGETS=ON` и `OFF`. Для каждого выполнены `cmake --build <каталог>`,
`ctest --test-dir <каталог> -N` и `ctest --test-dir <каталог> --output-on-failure`.
Базовые журналы `headless.ctest.log` и `widgets.ctest.log` фиксируют 44/45 и 56/58.
`test_common_sockets` упал на `send` в обоих профилях. `test_ads_qmake_package`
достиг тайм-аута, qmake-пакет SOM прошёл. Включая GUI-установку, остальные тесты прошли.

Контрольный локальный прогон создан через `tests/pcap_fixture.py`, `ads_eval score --packets`
и `dataset_evaluation.py --dataset fixture --split test --details … --report …`.
Артефакты в `build/web-migration-reference/outputs`. Контрольные SHA-256

| Файл | SHA-256 |
| --- | --- |
| `fixture.pcap` | `e73efb703b0cbcf71c9d579923c7cc5fed8eace709cd6ef7a2b0464bba993359` |
| `score/scores.jsonl` | `f3a7b7895c5e269ed970198bf561c0e5111ca286dc7452d24bbc5ac1da9703ba` |
| `score/packets.jsonl` | `80118076d37881e05db5fbbe4782b27d4f3f7702609a1cc5e73b9538d8fdf062` |
| `details.jsonl` | `ebce36d0656fa134727a2e6255aab73638f9d0e8a02a8337198e19c0960771fb` |

Прежнее описание Experiments требует Qt-окно. Веб использует его наблюдаемые критерии
и форматы версии 1. ABI ядра версии 3 при миграции не менялся. Возраст подтверждения и
стабильные идентификаторы протокола устройства принадлежат отдельному контракту.

## Служба, протокол и браузер

- Лаунчер запускает `adsd` с базой из конфигурации контроллера и ждёт завершения
  процесса перед выгрузкой. Новый тест лаунчера сначала получил 6 ожидаемых сбоев
  со старой точкой входа, после переключения прошёл 9/9. Тесты процесса проверили
  запуск без дисплея, SIGTERM, отдельный рабочий каталог и чистый префикс.
- Общие JSON-примеры, журнал результата и сценарий потери ответа проверены в
  `test_device_link` и Java. Протокол HTTPS использует клиентский сертификат и
  ограниченную очередь событий. В закрытой вкладке и во время перезапуска Spring Boot
  фикстура сохранила захват и автоматическое правило. После восстановления связи
  сервер отдал ту же тревогу один раз.
- Playwright проверил создание, смену приоритета и удаление правила на файловом кольце
  с фикстурой Netlink, настройки и запрос деталей SOM. Сервер отклонил отсутствующий или
  чужой сертификат и команду наблюдателя. Журнал устройства хранит принятый ID до
  мутации и сверяет незавершившийся результат с наблюдаемой политикой после перезапуска.
- В Experiments прошли браузерный запуск настоящего `ads_eval` с выбором исходной
  оценки и пакета, вычисление метрик сценарной разметки, переход из FP, два повтора
  штатного бенчмарка и импорт неполного JSONL. Java проверила выход за каталог задания,
  ссылку, постраничное чтение с наносекундами и завершение дочерней задачи при отмене.
  Сценарий датасета сначала выявил, что браузер после завершения оставался на входном
  манифесте. После исправления он открывает итоговые метрики. Проверка повторного
  запуска после некорректного PCAP сначала воспроизвела выбор удалённого входа.
  При замене файлов форма теперь сбрасывает отсутствующий вход и запускает исправленный PCAP.
- В отдельном браузерном прогоне установленный `ads_eval` обработал синтетический
  PCAP из 100 000 пакетов. Chromium открыл вторую страницу, выбрал исходную оценку
  429 и вернулся к первой странице. `cmp` подтвердил совпадение 30 000 строк оценок
  и 100 000 строк метаданных пакетов с исходным `ads_eval`. Журналы в
  `build/web-large-browser/verification.log` и `parity.log`.

Команды веб-проверок выполнялись из корня репозитория и `web/frontend`.

```sh
(cd web/server && ./mvnw -o -B -Dmaven.repo.local="$PWD/../../build/web-toolchain/m2" package)
npm --prefix web/frontend ci --offline
npm --prefix web/frontend run build
(cd web/frontend && export JAVA_HOME="$PWD/../../build/web-toolchain/java21" && \
  export PATH="$JAVA_HOME/bin:$PATH" && \
  KOHMAR_TEST_ADS_EVAL="$PWD/../../build/web-final-qt6/ads_eval" \
  KOHMAR_TEST_DEVICE_LINK="$PWD/../../build/web-final-qt6/tests/test_device_link" \
  KOHMAR_CHROMIUM=/usr/bin/google-chrome npm test)
```

Maven 3.9.11, Spring Boot 4.1.3, компиляция `--release 21`, Java-тесты 7/7.
Playwright 9/9 на Eclipse Temurin 21.0.13.1 и Chromium. TypeScript и Vite 7.3.8
собрали браузерное приложение. Сборка C++ работает отдельно от Maven и npm.
[Документация Spring Boot 4.1](https://docs.spring.io/spring-boot/4.1/) ·
[Поддерживаемые версии Vite](https://vite.dev/releases)

## Стенд Linux

Собран `ads_netfilter.ko` для `7.3.6-300.fc45.x86_64` из исходников этой ревизии.
Kbuild с заголовками в локальном SDK собрал отдельные объекты и сообщил об отсутствии
`vmlinux` для BTF. Одноразовая QEMU-ВМ на TCG имела отключённый сетевой интерфейс,
x86-64 и страницу 4096 байт. В сценарии `test_adsd_vm.py` подтверждены старт с выбранной
SQLite, защита от второго запуска, автоматическое правило `-1`, вердикт для следующей
UDP-датаграммы, увеличение счётчика совпадений, SIGTERM и выгрузка. Интервал от отметки
перед последней отправкой до чтения правила составил 175 мс в одном прогоне. Это
измерение включает планирование и опрос в госте. Из чистого установленного префикса
Qt 6 процедура повторена в образе без файлов `libQt6Gui` и `libQt6Widgets`.
Лаунчер завершился с кодом 0, тот же замер составил 147 мс. Первая попытка
превысила время ожидания запуска в госте. Повтор добавил журнал в диагностику и дал
службе 45 секунд на запуск. Гостевой журнал `guest-final-headless-diagnostics.log`.
[Тест стенда](../tests/test_adsd_vm.py)

В объединённом прогоне установленный `adsd` с TLS-бэкендом Qt поднял правило и
заблокировал следующую UDP-датаграмму, пока Spring Boot был выключен. Правило
прочитано через Netlink через 159 мс после отметки перед последней отправкой.
После запуска Spring Boot доступный только через loopback HTTPS принял события по
mTLS. Chromium показал одну запись исходной тревоги SOM со статусом «Подтверждено»
и правилом `-1`. После перезапуска сервера и повторного входа браузер показал ту же
запись. В госте `adsd` завершился штатно и модуль выгрузился. Использовался
`test_adsd_vm.py --device-config … --hold-seconds 90` и изолированный QEMU user
network с перенаправлением единственного TLS-порта. Журналы в
`build/web-migration-vm/combined/guest.log` и `browser-reopen.log`.
В повторе оператор создал браузером правило для тестового адреса, сменил его приоритет
и удалил. Колонки желаемой и подтверждённой политики отразили изменения, подтверждённый
снимок получен из Linux Netlink. Журналы `guest-policy.log` и `run-policy.log`.

В той же ВМ запущены исходный и актуальный `receiver_ring_test` через одну команду
`netfilter_capture_benchmark.py --application … --repeat 2 --windows 5 --pace-ms 45`.
В обычной фазе и восстановлении в каждом повторе обе версии обработали 100 из 100
пакетов, выдали 5 оценок и сообщили нулевые потери. При перегрузке обе выдали одну
оценку за повтор. Исходный захватил 9 записей, актуальный 6–8. Разница пришлась на
потери ядра и кольца, очереди захвата и оценок оставались без потерь. Медианы обычной
фазы по повторам составили 62–75 мс до изменения и 72–82 мс после. Это два повтора
на TCG, с границей «последняя отправка UDP до подписчика оценки SOM». Логи лежат в
`build/web-migration-vm/guest.log` и `guest-adsd.log`.

## Переключение сборки и установки

Удалены исходники и ресурсы Qt Widgets, qmake-входы ADS и SOM и прежняя конфигурация
запуска CLion. Регрессии поставляемых моделей сохранены в `test_ads_models`.
`som_demo` использует прежний загрузчик выборки, обучение и распознавание вектора.
В чистый префикс устанавливаются `ADS`, `adsd`, `ads_drvctl`, `ads_eval`, `pst_demo`,
`som_demo`, ресурсы, скрипты экспериментов и unit устройства. Веб-пакет состоит
из самостоятельного JAR, `dist` и unit веб-сервера.

| Проверка | Фактический результат |
| --- | --- |
| CMake с Qt 6 до переключения | 24/24 выбранных сценария в отдельном снимке, включая GUI-установку, Experiments и headless-сценарии |
| qmake перед удалением целей | ADS и SOM собраны в отдельных каталогах. `check_cxx_standard.py --build-log` подтвердил 98 и 9 команд ISO C++23 соответственно |
| Чистый профиль Qt 6.11.2 | 51/51 с разрешённым loopback. В первом прогоне внутри песочницы упал `test_common_sockets`. Установка в чистый префикс и `ldd` прошли |
| Чистый профиль Qt 5.15.18 | 51/51 после указания `QT_PLUGIN_PATH` и `LD_LIBRARY_PATH` локального SDK и разрешения loopback. При первом запуске из песочницы Qt не нашёл QSQLITE и установленные разделяемые библиотеки |
| Режим ISO C++23 | По 155 команд компиляции в обоих чистых профилях. Проверка Make контроллера также прошла |
| ASan, UBSan и LeakSanitizer | Собраны `adsd` и `test_device_link` через пресет `asan-ubsan`. `test_device_link` и `test_adsd_startup` прошли 2/2 с библиотеками SDK из `LD_LIBRARY_PATH` за пределами песочницы. В песочнице LeakSanitizer не смог подключиться к процессу |
| Покрытие ветвей при переходе на headless, Clang 23 | `python3 tests/run_branch_coverage.py build/web-final-coverage` запустил 49/49 тестов и измерил 3832/5243 ветвей, 73,09%. После объединения с профилями четырёх успешных Playwright-сценариев устройства и повторного `test_device_link` получено 3971/5243, 75,74%. [Новый замер основного прогона](#покрытие-ветвей-и-проверка-фоновых-задач) |
| Модели и отчёты | `cmp` подтвердил совпадение исходных строк оценок, пакетов и подробностей. Агрегаты совпали после удаления поля ревизии |
| Обновление предыдущего префикса | Старый `ADS --initialize-policy` создал тестовую SQLite. Два запуска установленного `adsd` с SIGTERM сохранили контрольные суммы настроек, выборок, обратной связи и пользовательскую запись SQLite. Старый и новый `ADS --check-policy` подтвердили доступность базы. `cp -a` и прежний CLI проверили восстановление копии профиля в отдельном каталоге |
| Независимая веб-установка | JAR и `dist` скопированы в отдельный префикс. Из постороннего каталога запущен `java -jar`; `curl --location` получил браузерный HTML и с учётной записью прочитал `/api/devices/lab`. SIGTERM завершил Spring Boot штатно |
| Юниты systemd | `systemd-analyze verify` прошёл для обоих юнитов. Работа лаунчера, управления модулем и процесса проверена внутри одноразовой ВМ |
| Форматирование, скрипты и CI | `clang-format 18` для изменённых строк, `git diff --check`, Ruff и ShellCheck прошли. YAML обоих workflow разобран локально. Веб-проверки подключены отдельными заданиями. Удалённый запуск GitHub Actions остаётся открытой проверкой |

Целевой `clang-tidy` 23 обработал 11 изменённых исходников C++ без сообщений о новых
предупреждениях. Повторный `test_device_link` на Qt 5 и Qt 6 также проверил просроченную
и чужую команды, состояния обучения и отказ сохранить пустую выборку PST. Для браузерных
фикстур закрытие входного канала теперь штатно завершает `QTest` и сохраняет LLVM-профиль.
Суммарный отчёт в `build/web-final-coverage/combined-coverage/html/index.html`.

Окончательные журналы C++ расположены в `build/web-final-qt6.loopback.log`,
`build/web-final-qt5.sdk-run.log` и
`build/web-migration-pre-cutover/widgets.ctest.log`. Для CMake использованы команды
`cmake -S ADS -B build/web-final-qt{5,6}`, `cmake --build`, `ctest -N`,
`ctest --output-on-failure`, `cmake --install` и
`python3 tools/check_cxx_standard.py --compile-commands ...`. Для обоих чистых
профилей указаны `-G Ninja -DKOHMAR_QT_MAJOR_VERSION=<5 или 6>` и
`-DBUILD_TESTING=ON -DKOHMAR_BUILD_EVAL=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON`.
Пары `-DCMAKE_DISABLE_FIND_PACKAGE_Qt5Gui=ON -DCMAKE_DISABLE_FIND_PACKAGE_Qt5Widgets=ON`
и `-DCMAKE_DISABLE_FIND_PACKAGE_Qt6Gui=ON -DCMAKE_DISABLE_FIND_PACKAGE_Qt6Widgets=ON`
запрещали поиск графических компонентов. Связи бинарников проверены в тесте
`test_installed_products`.

Перед переключением из каталогов `build/web-migration-pre-cutover/qmake-ads` и
`qmake-som` запущены `qmake /absolute/snapshot/ADS/ADS.pro` и
`qmake /absolute/snapshot/SOM/SOM.pro`, затем `make`. Контроллер также собран через
`make -C drvctl` в отдельном снимке. Для стенда выполнен `make -C netfilter KDIR=…`.
`ctest -N -R '^test_adsd_vm$'` в профиле стенда нашёл один сценарий.

## Открытые проверки

| Проверка | Команда и недостающая предпосылка |
| --- | --- |
| ARM64 и измерения под целевой нагрузкой | Запустите `python3 tests/test_adsd_vm.py --bin-dir build/device --module-dir netfilter --launcher tools/project_lifecycle.py --device-config /path/to/device.json --hold-seconds 90` и `python3 tests/netfilter_capture_benchmark.py --application build/tests/tests/receiver_ring_test --repeat 2` на целевом ядре. Доступен стенд x86-64 с TCG. Для отдельного замера задержки до браузера нужны синхронизированные метки события, его получения сервером и первого отображения |
| Полевые метрики CICIoT2023 и IoT-23 | `ads_eval score --pcap … --profile ADS/assets --output … --packets` и `python3 tools/dataset_evaluation.py experiment.json --dataset … --split test`. Нужны исходные PCAP и соответствующая разметка. Тесты используют синтетические сценарные и Zeek-фикстуры |
| Запуск и откат установленного unit на целевой ОС | `systemctl start kohmar-adsd`, `systemctl stop kohmar-adsd` и команды обновления из руководства. Нужен целевой systemd с установленной парой ядра и устройства. Статическая проверка юнитов и чистая установка выполнены локально |
| Статический анализ на версии LLVM из CI | `CC=clang-21 CXX=clang++-21 cmake --preset quality`, `cmake --build --preset quality` и `python3 tools/check_cpp.py build/quality --tidy-runner /usr/lib/llvm-21/bin/run-clang-tidy` на Ubuntu 26.04. Локально доступны LLVM 23.1.6 и Clazy 1.17 |
| Удалённые задания | `gh workflow run web.yml --ref <ветка>` и [команды пресетов качества](BUILDING.md#code-quality-checks) на соответствующем runner. Нужна опубликованная ветка с изменениями. Локальные результаты с санитайзерами приведены в начале отчёта |

Шкала браузера строит точки по открытой странице отчёта. Исходные строки остаются
доступны листанием. Очередь телеметрии повторяет события в пределах одного запуска
службы. При потере питания остаются серверная история и сохранённый локальный журнал
команд. Проверки браузера выполнялись на локальных входах. Ошибки DNS, сохранение
желаемой политики при потере подтверждения и запись выборок дополнительно покрыты
прикладными тестами C++.
