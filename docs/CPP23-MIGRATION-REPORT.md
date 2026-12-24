# Внедрение C++23

Результаты относятся к ревизии и версиям инструментов, указанным ниже.
Текущая поставка устройства использует Qt 6. [Сборка и CI](BUILDING.md)

Исходная ревизия `e2f71c26e9b33c7ae2d56fe8b923d5a8513fb755`. Правки в
`drvctl/module_settings.cpp`, `Runtime/adapters/capture_detection.cpp`,
`PST/pst_node.cpp` и `SOM/selforganizedmap.cpp` уже были в рабочем дереве.
Проверены эти правки и значения контроллера по умолчанию. Отдельно исправлен
контракт конфигурации. Контроллер принимает ключ `target` и отклоняет `targert`
как неизвестный ключ.
[План миграции](CPP23-MIGRATION-PLAN.md)

## Решения по кандидатам

| Кандидат | Решение и причина |
| --- | --- |
| Контроллер | Три вызова `std::ranges::contains` прямо проверяют принадлежность ключа, цели и приоритета. Проверены отказы при неизвестных ключах и значениях, значение `local_both` при отсутствии `target` и загрузка политики перед включением фильтрации. |
| Runtime, TCP | `optional::transform` выполняет одно преобразование наблюдения в оценку. Пустая очередь даёт пустой результат. Параметры реакции извлекаются до перемещения наблюдения. |
| Runtime, потоки | `optional::transform` сохраняет то же построение оценки с одним дополнительным выражением для индекса ячейки. Отрицательный индекс даёт пустой `winner`. |
| PST, индексы | `std::ranges::iota(symbols, 0u)` заполняет существующий вектор индексами соответствующего типа. Сортировка и расчёт вероятностей используют тот же порядок входных значений и те же вычисления. |
| PST, чтение записей | Оставлена вставка с перемещающими итераторами после полной проверки файла. Вызов `samples.append_range(loaded \| std::views::as_rvalue)` требует библиотеку с поддержкой обеих операций. |
| SOM, оценка | `optional::transform` связывает наличие оценки с наличием найденной ячейки. Лямбда использует ссылку на вход только во время вызова. Сохраняются точная метка известного образца и порядок расчёта дистанции и оценки для остальных образцов. |
| Capture, Netlink, ABI | Длина кадра проверяется перед созданием `span`. Кадр копируется до освобождения слота, отображение живёт дольше читателя кольца. Netlink проверяет длины атрибутов и возвращает владеющий буфер. Преобразования IPv4 и портов выражены через `ntohs` и `ntohl`. Ручного разворота для `std::byteswap` в этих путях нет. |
| Platform, рабочий поток | Вызовы `StdThread::start` передают лямбды, захватывающие `this`. `std::move_only_function<void()>` компилируется и запускается на матрице, но здесь не упрощает владение. Вернуться при появлении задачи с захватом ресурса единственного владельца и проверить Qt-соединения, остановку и фикстуру `StdThread::start`. |
| Platform, логгер | `std::println` и `std::print` доступны для libstdc++ 14, а на профиле 13 отсутствует `<print>`. Дополнительно замена должна сохранить байты сообщения на stdout, немедленный сброс строки через `std::endl` и отдельную запись символа. Вернуться при единой поддержке с проверкой вывода в файл и терминал. |
| Detection и Capture, `AlertFeedback` | `std::expected<void, FeedbackError>` выражает факт сохранения и диагностируемую ошибку. Пока действует `FeedbackFailure` с типизированной причиной, сообщением и путём. После поддержки на всей матрице проверить старую версию модели, сбой записи, порядок сохранения и повтор снятия правила. |
| Policy, `PreparedRules` | `std::expected<QList<policy::CreateRule>, policy::RuleChangeError>` подходит для результата подготовки. Текущий `std::variant` сохранён из-за профилей Clang 18. |
| Policy, `BootRead` и `Commit` | Возможны `std::expected` с перемещаемым снимком или объектом фиксации. Вернуться после пробы с типами из порта и SQLite. Сохранить время удержания блокировки и снимок при повторной отправке. Подтверждение, отказ и `Pending` остаются самостоятельными исходами публикации. |
| SOM, `loadSomSamples` | Отложен типизированный итог с выборкой и размером опорного окна либо причиной и путём. Вернуться после проверки `expected` для загрузчиков. Проверить старый файл без `#window`, отсутствие файла и усечённый вектор. |
| PST, `Samples::loadFromFile` | Отложен итог с числом записей и эпохой либо причиной и путём. После поддержки `expected` проверить бинарные состояния, старые записи без эпохи и сохранение прежней выборки после ошибки. |
| Application и клиенты | Публичные исходы коррекции, сообщения, Qt-переводы и коды CLI сохранены. Вернуться к вызывающему коду вместе с соответствующей миграцией порта. Порядок сохранения коррекции и снятия правила остаётся в прикладном сценарии. |
| Тесты, фикстуры, бенчмарки | Уточнено покрытие прежнего контракта `drvctl`. Фикстуры используют действующие публичные типы и режим ISO C++23. Вход и seed штатных бенчмарков сохранены. Для Runtime дополнительно проверен тот же поток результатов после построения `DetectorScore`. |

Модули, генераторы и новые контейнеры не решают отдельной задачи в рассмотренных участках.

## Пробы библиотеки

Пробы выполнены на Ubuntu 24.04, Qt 5.15.13 и Qt 6.4.2, CMake 4.4.2. Версии
заголовков получены командой `printf '#include <version>\n' | "$cxx" -std=c++23 -dM -E -x c++ -`.
Для Clang стандартная библиотека выбрана через `--gcc-install-dir=/usr/lib/gcc/x86_64-linux-gnu/13`
или `--gcc-install-dir=/usr/lib/gcc/x86_64-linux-gnu/14`.

| Вызов | GCC 14.2.0, libstdc++ 14 (`20240908`) | Clang 18.1.3, libstdc++ 13 (`20240904`) | Clang 18.1.3, libstdc++ 14 (`20240908`) |
| --- | --- | --- | --- |
| `ranges::contains` для `array<string_view, 12/6/13>` и `string` | Прошёл | Прошёл | Прошёл |
| `ranges::iota(vector<unsigned>, 0u)` | Прошёл | Прошёл | Прошёл |
| `optional::transform` для `TcpObservation&&`, `FlowObservation&&` и `const Match&` | Qt 5 и 6, прошёл | Qt 5, прошёл | Qt 6, прошёл |
| `expected<void, int>` с возвратом `unexpected(2)` | Прошёл | Недоступен | Недоступен |
| `expected` с типами обратной связи, Policy, SQLite и файлов моделей | Qt 5 и 6, прошёл | Qt 5, недоступен | Qt 6, недоступен |
| `vector<string>::append_range` с `views::as_rvalue` | Недоступен | Недоступен | Недоступен |
| `move_only_function<void()>` с `unique_ptr` в `std::thread` | Прошёл | Прошёл | Прошёл |
| `println("{}", std::string)` и `print("{}", char)`, с линковкой и перенаправлением stdout | Прошёл | Нет `<print>` | Прошёл |

Каждая пара компилятора и библиотеки проверена с `-std=c++23 -fsyntax-only` для
`<expected>` и типов проекта. Clang 18 объявляет `__cpp_concepts=201907L`,
а оба выпуска libstdc++ требуют как минимум `202002L` для `std::expected`.
Условие возврата для всего этапа — отдельное
обновление минимального инструментария, после которого эти же пробы проходят во
всех профилях. В проверку обновления входят CMake, Make, qmake, Qt moc и Clazy.

## Исходный прогон

Чистый снимок получен через `git archive HEAD`. Контроллер из снимка собран
с `cmake -S "$scratch/head" -B "$scratch/baseline-controller" -G Ninja
-DCMAKE_CXX_COMPILER=g++-14 -DKOHMAR_BUILD_QT=OFF -DBUILD_TESTING=ON`.
Исходный `test_drvctl` прошёл через CTest. До исправления опечатки вызов
`python3 tests/test_drvctl.py "$scratch/baseline-controller/drvctl_test_process" -v`
проверил исходный бинарник с набором из 33 сценариев.

В отдельной копии сборки Qt 6 Widgets заново скомпилированы четыре исходных файла из
HEAD. С параметрами Clang 18 и Qt 6, совпадающими с итоговой сборкой, прошли все
10 найденных тестов:

```sh
cmake --build "$build" --parallel 2 --target all capture_benchmark detection_evaluation
ctest --test-dir "$build" --output-on-failure --parallel 2 \
  -R '^test_(anomaly_processing|headless_client|pst|pst_cli|som|som_window|receiver|readers|drvctl|detection_evaluation)$'
```

## Проверка миграции C++23

Сборки и журналы до исправления опечатки находятся в `build/cpp23-verify.HpLiXv`.
Для CMake использованы отдельные каталоги. В копиях имеющихся сборок изменённые
единицы трансляции скомпилированы повторно. Для профилей с Qt команды запуска
были следующими.

```sh
cmake -S . -B "$build" -DBUILD_TESTING=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
python3 tools/check_cxx_standard.py --compile-commands "$build/compile_commands.json"
cmake --build "$build" --parallel 2 --target all capture_benchmark detection_evaluation
ctest --test-dir "$build" -N
ctest --test-dir "$build" --output-on-failure --parallel 2 \
  -LE '^qmake$' -E '^test_common_sockets$'
ctest --test-dir "$build" --output-on-failure -R '^test_common_sockets$'
```

Контроллер без Qt собран с `cmake -S . -B "$build" -G Ninja
-DCMAKE_CXX_COMPILER=g++-14 -DKOHMAR_BUILD_QT=OFF -DBUILD_TESTING=ON
-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`. После сборки прошёл `ctest --test-dir "$build"
--output-on-failure`, 1 из 1. В профиле Qt 5 без Widgets отдельный отбор
`ctest --test-dir "$build" -R '^test_architecture(_rejections)?$' --output-on-failure`
нашёл два теста. Оба прошли.

Проверка фактических команд охватила 114 из 114 отслеживаемых файлов `.cpp`,
включая `ADS/cli/main.cpp`, `capture_benchmark.cpp` и
`coverage_exit_fixture.cpp`. В базе контроллера 13 команд ISO C++23, в каждой
базе без Widgets 136, в каждой базе с Widgets 176, в профиле покрытия Clang 177.
Числа команд учитывают файлы, которые используются несколькими целями, и
сгенерированный код Qt.

| Профиль | Основной CTest | Сокеты |
| --- | --- | --- |
| Qt 5 Widgets, GCC 14 / libstdc++ 14 | 50/50 | 1/1 |
| Qt 5 без Widgets, Clang 18 / libstdc++ 13 | 41/41 | 1/1 |
| Qt 6 Widgets, Clang 18 / libstdc++ 14 | 50/50 | 1/1 |
| Qt 6 без Widgets, GCC 14 / libstdc++ 14 | 41/41 | 1/1 |

Тест сокетов вынесен из основного прогона из-за запрета `socket()` в песочнице.
Повторные запуски с доступом к Unix-сокетам и TCP loopback завершились успешно.
Проверки qmake выполнены отдельно.

На GCC 14 и Clang 18 для контроллера выполнены следующие команды с абсолютным
путём к выбранному компилятору. Нативный Make запускался с копией исходников.

```sh
make -C "$scratch/native/drvctl" -B -j1 CXX="$compiler" LINK="$compiler"
# В отдельном каталоге для каждого компилятора
"$qmake" -spec "$spec" -early "QMAKE_CXX=$compiler" "QMAKE_LINK=$compiler" \
  "$repo/drvctl/ads_drvctl.pro"
make -j1
python3 tools/check_cxx_standard.py --build-log "$log"
```

Четыре полных журнала содержат по 6 команд ISO C++23. Qt 5 использовал `qmake` и
`linux-g++`, Qt 6 — `qmake6` и `linux-clang`.

Для ADS и SOM в обоих профилях выполнены проверки упаковки в отдельных
каталогах. Фикстура запускает qmake и Make и проверяет комплект ресурсов.

```sh
python3 tests/test_build_artifacts.py ads "$qmake" /usr/bin/make "$compiler" "$spec"
python3 tests/test_build_artifacts.py som "$qmake" /usr/bin/make "$compiler" "$spec"
```

Прошли все четыре запуска. В каждом профиле проверены 77 команд ISO C++23
для ADS и 9 для SOM. ADS открыл поставляемую SQLite-базу.

Отдельный вход ADS проверен на Fedora с GCC 16.2.1 и Qt 6.11.2. Команды
`cmake -S ADS -B "$build" -DCMAKE_EXPORT_COMPILE_COMMANDS=ON` и
`cmake --build "$build" --parallel 2 --target ADS` завершились успешно.
Проверены 85 команд ISO C++23 и запуск
`"$build/ADS" --check-policy "$build/ads-data/db_firewall.sqlite"`.

Для ASan/UBSan использован профиль `asan-ubsan` с Clang 18 и Qt 5. Собраны и
проверены `test_pst`, `test_som`, `test_receiver`, `test_anomaly_processing`
и `test_headless_client`. Первый прогон упёрся в ограничение LeakSanitizer
на доступ к потокам. Повторный запуск с включённым LeakSanitizer прошёл 5/5.

```sh
cmake --preset asan-ubsan -B "$build" -DKOHMAR_QT_MAJOR_VERSION=5
cmake --build "$build" --parallel 2 --target \
  test_pst test_som test_anomaly_processing test_headless_client test_receiver
UBSAN_OPTIONS=print_stacktrace=1 ctest --test-dir "$build" --output-on-failure \
  -R '^test_(pst|som|anomaly_processing|headless_client|receiver)$'
git diff --no-color --unified=0 -- '*.cpp' \
  | clang-format-diff-18 -p1 -binary clang-format-18
ruff check --no-cache tests tools
git diff --check
```

Проверка форматирования C++ дала пустой diff. Ruff 0.15.6 прошёл.

В профиле покрытия Clang 18 прошли 52/52 тестов, включая
`test_coverage_manifest` и `test_installed_products`. Команда
`python3 tests/run_branch_coverage.py "$build"` измерила 4343 из 5372
ветвей (80,85%). В отдельной сборке с libstdc++ 13 заново скомпилирован
`coverage_exit_fixture.cpp` и пройден `test_common_sockets`.
Для статического анализа использованы clang-tidy 18 и Clazy с заголовками libstdc++ 13.

```sh
python3 tools/check_cpp.py "$build" --tidy-runner /usr/lib/llvm-18/bin/run-clang-tidy \
  --clazy-cxx-include-dir /usr/include/c++/13 \
  --clazy-cxx-include-dir /usr/include/x86_64-linux-gnu/c++/13 \
  --clazy-cxx-include-dir /usr/include/c++/13/backward --jobs 2
```

Оба анализатора завершились успешно, предупреждений в коде проекта нет.
Для TSan и стенда netfilter в этой миграции нет затронутых путей синхронизации
или обмена с ядром. Содержимое `KernelAbi/` и `netfilter/` совпадает с HEAD.

## Сравнение на фиксированном входе

Снимки HEAD и рабочего дерева проверены на одном CPU с Clang 18 и Qt 6.
Штатный бенчмарк подал
2 000 000 синтетических пакетов. В отдельном прогоне с тем же входом оценки
получены через `CaptureDetection`. Он также проверил пустой результат до подачи
пакетов, тип наблюдения, параметры оценки и порт TCP-реакции.
[Методика замеров](../tests/README.md#воспроизводимые-замеры)

```sh
taskset -c 1 "$build/tests/capture_benchmark"
taskset -c 1 "$runtime_benchmark"
taskset -c 1 "$build/tests/detection_evaluation" > "$csv"
cmp "$baseline_csv" "$working_csv"
```

В каждой паре совпали 400 000 TCP-оценок, 100 000 SOM-оценок и хеш порядка,
значений и индексов ячеек
`35f23a7fed3aa8caaa50dea90c21fde227f4f9466470951b456d2903cf0576d9`.
Потери кадров и оценок равны нулю. CSV `detection_evaluation` с seed 1729
совпали побайтно. Их SHA-256 —
`15f1b6451f7ea53fa3b73e9493ea0e893a4b4fa9d1d423c9db55586bf2f3db6e`.

## Исправление ключа `target`

Для нового сценария проверены `start` и `restart` с `targert` в двух
вариантах конфигурации. До исправления все четыре запуска вернули код 0.
После исправления каждый возвращает код 1 с сообщением
`unknown key targert`. Фикстура подтверждает отсутствие операций с модулем
и устройствами. Положительные тесты используют `target` и проверяют
`local_both` при отсутствии ключа.

```sh
python3 tests/test_drvctl.py "$build/drvctl_test_process" \
  DriverControlTest.test_start_and_restart_reject_misspelled_target_without_device_operations
cmake --build "$build" --parallel 2 --target ads_drvctl drvctl_test_process
ctest --test-dir "$build" -N -R '^test_(drvctl|project_lifecycle)$'
ctest --test-dir "$build" --output-on-failure -R '^test_(drvctl|project_lifecycle)$'
```

В сборке без Qt прошёл `test_drvctl` со всеми 34 сценариями. В каждом из
четырёх профилей Qt прошли `test_drvctl` и `test_project_lifecycle`.
Нативный Make и qmake повторно собрали контроллер на GCC 14 и Clang 18.
Проверка журналов подтвердила ISO C++23. Целевой clang-tidy для
`drvctl/module_settings.cpp` не сообщил предупреждений в коде проекта.
Проверки clang-format и Ruff прошли. Журналы находятся в `build/drvctl-target.dqkXF6`.
