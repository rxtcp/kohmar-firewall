# Тесты текущего поведения

Пользовательские сценарии запускаются под Linux с CMake, компилятором C++23, Qt 6
Core, Network, Sql и Test, плагином QSQLITE и Python 3.9 или новее.
Сокетные тесты используют локальные Unix- и TCP-сокеты. Для обмена по mTLS
нужны утилита `openssl` и поддержка TLS в Qt Network. Веб-проверки используют
Java 25, Gradle Wrapper, Docker и версию Node.js из
[web/frontend/.node-version](../web/frontend/.node-version), отдельно от CMake.

Из корня репозитория соберите пользовательские тесты с файловым вычислителем.

```sh
cmake -S . -B build/tests -DBUILD_TESTING=ON -DKOHMAR_BUILD_EVAL=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build/tests
ctest --test-dir build/tests -LE '^kernel$' --no-tests=error --output-on-failure
```

Этот набор не загружает модуль ядра. Для реального модуля используйте
[одноразовую Linux ВМ](#запуск-на-стенде-netfilter). В GitHub Actions задания
[Code quality](../.github/workflows/quality.yml),
[Web migration](../.github/workflows/web.yml) и
[Research acceptance](../.github/workflows/research.yml) проверяют сборку, веб
и исследовательский smoke-набор. `firewall-vm` и `duration-pilot` запускаются
вручную с `main` на отдельных стендах.

Для отдельной проверки протокола устройства достаточно собрать цели
`test_device_commands` и `test_device_link`. Тест `test_device_exchange` поднимает
локальный HTTPS-сервер на свободном порту и подаёт ответы в настоящий клиент C++.
Сертификаты действуют только в пределах временной фикстуры. Spring Boot, PostgreSQL,
модуль ядра и доступ к внешней сети для этого набора не нужны.

```sh
cmake --build build/tests --target test_device_commands test_device_link
ctest --test-dir build/tests -R '^test_device_(commands|link|exchange)$' --no-tests=error --output-on-failure
```

Для проверки фоновых задач используйте профиль TSan и GDB. В штатный прогон
входит `test_device_link` с файловым кольцом и фикстурой Netlink. Сценарии с
TLS-сервером запускаются отдельно в обычном CTest и в Playwright.

```sh
cmake --preset tsan
cmake --build --preset tsan --parallel 2
ctest --preset tsan --repeat until-fail:5 --output-on-failure
```

| Набор | Наблюдаемое поведение |
| --- | --- |
| PST | Формат выборок и DOT, циклический контекст, вероятности и логарифмическая оценка, дообучение и коды возврата консольного примера |
| SOM | Инициализация, выбор победителя, обновление соседей, округление при сравнении расстояний, формат данных и отображение результата обучения |
| `test_receiver` | Потоковые окна, очереди, модели и потери |
| `test_receiver_capture`, `test_receiver_ring_*` | Захват, чтение кольца, подготовка работников, восстановление, остановка, закрытие потокового окна в простое и счётчики |
| `test_receiver_tcp` | Состояние TCP-сессий, запись выборок и воспроизведение обратной связи |
| `test_common`, `test_packet_ring`, `test_common_sockets` | Конфигурация, ресурс кольца, дерево, потоки и очереди, обмен через локальные сокеты и владение адресом сигнала |
| `test_ads_models` | Регрессии поставляемых моделей PST и SOM, пороги, повторные TCP-рукопожатия и воспроизводимые окна |
| `test_device_link` | Контракт JSON, переполнение очереди, связь тревоги и подтверждённого правила, повтор команд после перезапуска |
| `test_device_commands` | Валидация команд, восстановление журнала, подтверждение фильтрации, DNS, приоритетов и настроек через публичный API |
| `test_device_exchange` | Локальный обмен по mTLS с одноразовыми сертификатами OpenSSL, проверка версии, номера подтверждения и запуска, повтор результата после HTTP 503 |
| `test_sqlite_policy`, `test_netlink_transport` | Миграция и атомарность хранилища, wire-формат, ответы и поколения страниц |
| `test_ads_paths` | Приоритет локальной базы, исторического пути и шаблона, путь без рабочего override |
| `test_installed_products`, `test_adsd_install` | Чистая установка, проверка библиотек Qt 6 без Gui и Widgets, ресурсные пути, сохранение SQLite и запуск из постороннего каталога |
| `test_adsd_startup`, `test_som_demo` | Запуск службы без дисплея, завершение по SIGTERM, обучение и распознавание в диагностическом CLI |
| Playwright | Правила и режимы Firewall, журнал команд, mTLS и роли, настройки и карта SOM, PCAP, разметка и исследовательские отчёты |
| `test_dataset_research` | Разрезы захватов, контроль пересечений, подготовка профилей, перенос и подбор порогов |
| `test_detection_evaluation` | Сравнение PST, SOM и базовой модели на фиксированных синтетических профилях |
| `test_saved_policy`, `test_alert_history` | Порядок и условия правил, DNS-селекторы, жизненный цикл автоматических правил, порог, хранение тревог и переходы коррекции |
| `test_detection_context`, `test_policy_context` | Сценарии обнаружения, обучения, публикации и восстановления с подставными портами контекстов |
| `test_anomaly_processing`, `test_policy_operations`, `test_receiver_ring_application*` | Политика с SQLite и фикстурой Netlink, добавление детектора, связь тревоги и правила, один источник результатов для двух подписчиков, остановка захвата и ожидание активной отправки |
| `test_headless_client` | Операции клиента на файловом кольце, потеря подтверждения, настройки, обучение и просмотр моделей |
| `test_architecture`, `test_architecture_rejections` | Публичные заголовки, прямые и транзитивные зависимости, запрет смешивания версий Qt и недопустимых включений |
| drvctl | Коды возврата, конфигурация по умолчанию, порядок операций при `start`, `stop` и `restart`, ошибки загрузки и открытия устройств |
| Скрипты запуска | `test_project_lifecycle` проверяет порядок старта и остановки устройства, включая остановку во время пересборки. `test_lab_session` проверяет выбор модуля по версии ядра, отказ запуска при ошибке сборки, конфигурации CLion, сигналы, отказ авторизации и сохранение ключей. Тесты используют заглушки для `modinfo`, Make, Docker, браузера и повышения прав. `ctest --test-dir build/tests -R '^test_(project_lifecycle\|lab_session)$' --output-on-failure` |
| netfilter | Команды по реальному Netlink, доступ к символьному устройству, размеры и смещения `mmap`, циклическая запись кольца, порог размера и доставка UDP до очереди SOM в `PacketReceiver` |

Тесты используют временные каталоги и копию поставляемой базы SQLite. Фикстуры подменяют ответы ядра для тестов ADS и системные вызовы для CLI-тестов drvctl. В тестах обработчиков ADS часы и входная очередь управляются фикстурой. SOM использует фиксированное начальное состояние генератора, а числовые ожидания задаются контрольными примерами.

Регрессионные тесты PST проверяют построение модели без контекста, отсутствие выборки и нормировку вероятностей после дообучения. Тесты SOM проверяют дробные расстояния, уменьшение скорости обучения и соседство прямоугольной карты. Тесты приёмника проверяют снимки TCP-состояний с номером предиктора, признаки flow и скорость потока, сброс счётчиков и изменение размера окна во время работы. Тесты ADS проверяют загрузку сохранённых правил, обработку отказов Netlink и доставку результатов подписчикам.

Сценарии приёмника отдельно запускаются фильтром `ctest --test-dir build/tests -R '^test_receiver(_capture|_tcp|_ring_.*)?$' -LE '^kernel$' --output-on-failure`. Для выборки используйте ту же команду с `-N`. Метки `context`, `integration`, `packaging` и `kernel` доступны через `ctest --print-labels`. По умолчанию сценарии используют файловое кольцо и настоящие рабочие потоки. Они проверяют порядок TCP-оценок, появление flow-аномалии после двух кадров, доставку нового кадра после простоя, IPv4-опции, очистку флагов готовности, ошибки открытия и отображения устройства и остановку при пустом кольце.

Для проверки предметных моделей и прикладных сценариев используйте сборку устройства. [Команды headless-сборки](../docs/BUILDING.md#build-application-operations-without-qt-widgets)

## Регрессии аудита `eb8a924`

Таблица фиксирует исходные проверки до веб-миграции. Номера соответствуют отчёту аудита.
Текущие прикладные проверки используют `test_policy_operations`, `test_sqlite_policy`,
`test_anomaly_processing`, `test_ads_models` и `test_headless_client`. Для выборки методов
используйте, например, `build/tests/tests/test_policy_operations kernelReceivesTheSnapshotOnlyAfterTheDesiredPolicyIsDurable`.

| Пункты | Проверка |
| --- | --- |
| 1 | `test_ads_policy` сверяет журнал отправок, желаемые строки SQLite и полученный от ядра снимок после потери подтверждений и запроса сверки. Отдельный случай проверяет сохранение снимка до первого обращения к ядру. |
| 2, 73 | Стенд запускает `drvctl` с временной SQLite и `sniffer=off`. UDP-запрет действует сразу после запуска. `test_drvctl` проверяет остановку запуска при отказе загрузчика. |
| 3–5 | `test_ads_policy` восстанавливает ручные правила при недоступном списке автоматических правил и переставляет адреса двух DNS-селекторов одной операцией. Стенд проверяет, что отказ снимка сохраняет обе прежние записи. |
| 6–9 | `test_ads_policy` проверяет приоритет нового адреса DNS, временный сбой и пустой ответ DNS, удаление пустого селектора и перекрывающиеся списки разных имён. |
| 10–12 | Стенд проверяет конкурирующих владельцев и очистку запретов при закрытии сокета. `test_readers` проверяет сверку неподтверждённого запрета и отзыв по повторной тревоге после заполнения истории. |
| 13, 14, 58 | `test_ads_policy` проверяет пункт паузы в меню, исходное состояние, потерянный ответ, выключенные хуки, покрытие предыдущим правилом и счётчик совпадений. Стенд проверяет счётчик по доставленным пакетам. |
| 15, 16 | Стенд проверяет отказ чтения обоих списков без `CAP_NET_ADMIN`. `test_ads_policy` отвергает повреждённые числовые поля SQLite. |
| 17–19 | Стенд проверяет очистку после сбоя запуска, восстановление занятого слота при закрытии и эксклюзивность открытия и отображения. |
| 20, 21 | `test_receiver` проверяет границу после потерь у обоих детекторов. `test_receiver_ring_overrun` проверяет порядок сохранившихся данных, а `test_receiver_ring_queue-pressure` проверяет лимит коротких пакетов и счётчик потерь. |
| 22–26 | Стенд проверяет однократное наблюдение loopback, сегментацию UDP и дефрагментацию. Модуль-фикстура проверяет оба направления `forward`. `test_receiver` проверяет длины UDP и ICMP. |
| 27–31 | Стенд проверяет захват отклонённого пакета, счётчик фильтрации, лимит правил, метаданные кольца, переименование интерфейса и оба приоритета. |
| 32–37 | `test_receiver_tcp` проверяет два направления SYN и FIN, подтверждения RST, истечение сеанса по времени захвата, восстановление ёмкости после 100 000 сеансов, границу обучения и детектирование остальных протоколов. `test_ads_training` проверяет очистку буферов после записи. |
| 38 | `test_ads_training` сравнивает оценки новой TCP-модели с прежним файлом обратной связи и после его удаления. |
| 39–46 | `test_pst` проверяет знаменатель поддержки, нулевой порядок, распределения после обратной связи, контекст, число обходов дерева и копирований распределений при оценке, экранирование и ошибку записи DOT. `test_receiver_tcp` проверяет оценку первого состояния, а `test_pst_cli` проверяет повреждённые и пустые данные и коды возврата. |
| 47–51 | `test_receiver` проверяет остальные IPv4-протоколы, число источников, время неполного окна, допустимого адресата запрета и совпадение оценок старого набора после перезапуска. |
| 52–57 | `test_ads` сверяет оценку после ложной тревоги с перезапуском и отклоняет старый образец. `test_receiver` проверяет очистку очереди при смене карты. `test_som` проверяет размерность, параметры, детерминизм и точное чтение сохранённых признаков. `test_som_window` сравнивает демонстратор и ADS на одном контрольном векторе. |
| 59, 60 | `test_ads_training` проверяет `250` для окна и `6` для TCP-порога до и после перезапуска, а также ошибку записи настроек. |
| 61–65 | `test_ads`, `test_ads_policy` и `test_ads_training` проверяют запрет редактирования отображаемого ID, единое окно правил, уникальность ID, сохранение запрета при ошибке записи обратной связи и блокировку параметров записи. Управление окном проверяется при задержке Netlink. Запись SQLite проверяется во время ожидания DNS. |
| 66–70 | `test_ads_install` проверяет запуск с одним `readerd.conf` и поставляемой базой без правил. `test_ads_policy` проверяет создание схемы и приоритет локальной базы. `test_ads` проверяет восстановление статуса SOM и крайние оценки графика. Проверка запуска уменьшает главное окно и убеждается в доступности прокрутки. |
| 71–75 | `test_common` проверяет синтаксис и повторное чтение. `test_drvctl` проверяет ошибки CLI и сохранение чужих файлов устройств. Стенд проверяет динамический major и ответы на некорректные команды. |
| 83–90 | `test_common_sockets` проверяет Unix- и TCP-адреса, нулевые байты, обрыв сокета, смену режима и владение адресом сигнала. `test_common` проверяет форматирование, завершение потоков, пул задач и метаданные AVL. `test_pst` проверяет запрет копирования арифметического предиктора. |
| 91–94 | `test_ads_install` проверяет комплект установленных ресурсов, а `test_som_qmake_package` проверяет файлы рядом со свежесобранным SOM. Стенд сверяет геометрию с `mmap.PAGESIZE`. `test_coverage_manifest` проверяет пути к исполняемым файлам каждой конфигурации. GUI- и CLI-фикстуры проверяют доступность команд и итоговое наблюдаемое состояние. |
| 95, 96 | `test_pst` и тесты SOM проверяют синтетические контрольные последовательности и окна, отделённые от обучения. Команды сборки и запуска описаны в [docs/BUILDING.md](../docs/BUILDING.md). |

## Регрессии ревизии `c271221`

Историческое соответствие исходным сценариям до веб-миграции.

| Дефект | Регрессионная проверка |
| --- | --- |
| Потеря сохранившихся кадров после перезаписи | `test_receiver_ring_overrun` получает все три сохранившихся кадра по порядку. Стенд сверяет опубликованный номер с номером кадра после оборота кольца. |
| Потеря подтверждений правил | `test_ads_policy` теряет оба ответа для каждой ручной операции и сверяет таблицу, SQLite и ядро. `test_readers` проверяет выдачу следующего ID при недоступности запроса сверки. |
| Буквальный нулевой адрес и порты ICMP | `test_ads_policy` проверяет ввод и чтение правил. Стенд сравнивает вердикты для `0.0.0.0` и `Any` и проверяет отказ добавить или изменить ICMP-правило с портом. |
| Автозапрет после ложной тревоги | `test_ads` проверяет снятие связанного правила для PST и SOM, включая отказ удаления и повтор с потерей подтверждений. |
| Отсев IPv4 вне локальных подсетей | `test_receiver` подаёт пары публичных и loopback-адресов в PST и SOM. |
| Длина TCP GSO и IPv4-фрагменты | Модуль-фикстура проверяет длину IPv4 на `sk_buff` с TCP GSO. `test_receiver` сверяет длину и признаки на пользовательской стороне. Стенд пропускает обычную фрагментированную UDP-датаграмму через `pre_routing` и проверяет сборку до проверки порта. |
| Выгрузка и большой список правил | Стенд читает правила во время выгрузки и после повторной загрузки, затем сверяет длинный список при ограниченном буфере сокета. `test_ads_policy` проверяет перезапуск постраничного чтения после изменения списка и сохранение последнего полного результата при ошибке страницы. |
| Повтор SYN, сохранение обратной связи и длина выборки PST | `test_ads` проверяет повтор рукопожатия на штатной модели, сохраняет поправку и сверяет оценку после перезапуска. `test_pst` считает байты, просмотренные при обращении к символам длинной записи. |
| Новые TCP-соединения, расстояние и метка SOM | `test_receiver` сравнивает ACK и SYN и проверяет смену режима записи. `test_som` проверяет вклад разнородных признаков. `test_ads` подаёт окна размеров, отсутствующих в штатной обучающей выборке. |
| Рост очередей и таблиц | `test_receiver` заполняет обе очереди. `test_readers` удерживает ответ ядра, пока GUI принимает новые тревоги, и проверяет пределы таблиц и привязку образцов к строкам. |
| Исчезновение DNS-группы | `test_ads_policy` исключает адрес, опустошает группу обновлением DNS и проверяет появление нового адреса при следующем запуске. |
| Запуск захвата и развёртывание | Стенд запускает `drvctl` с отсутствующим интерфейсом. `test_drvctl` проверяет настройки по умолчанию. `test_ads_install` устанавливает приложение во временный каталог и дважды запускает точку входа из другого каталога. `test_ads_training` имитирует ограничение размера файла и проверяет сохранность выборки PST и повтор записи. |
| Поворот корня | `test_common` проверяет поиск и повторную вставку после удаления листа. |

## Воспроизводимые замеры

```sh
cmake --build build/tests --target capture_benchmark detection_evaluation
build/tests/tests/capture_benchmark
build/tests/tests/detection_evaluation > build/tests/evaluation.csv
```

`capture_benchmark` подаёт 100 тысяч групп по 20 синтетических пакетов. В каждой группе идут
четыре TCP-пакета с фиксированными флагами и 16 UDP-пакетов. PST и SOM работают без публикации
правил. Порядок и значения оценок входят в SHA-256. Время окна измеряется от первого вызова
обработки пакета до получения оценки SOM. `rss_kib` содержит максимальный RSS процесса, а
`cpu_seconds` относится к измеренному циклу. Замер включает вычисление контрольного хеша.
Запуск с `--format-logs` дополнительно форматирует диагностику и передаёт её в пустой логгер.
Разность с обычным запуском оценивает CPU форматирования без стоимости вывода. Запускайте серии
на одном CPU и чередуйте порядок вариантов.
Переполнение, потеря кадров и повторное подключение проверяются отдельно через файловое кольцо.

В одноразовой ВМ, подготовленной для стенда netfilter, запустите
`python3 tests/netfilter_capture_benchmark.py --repeat 5`. Скрипт посылает фиксированные
UDP-датаграммы на loopback, чередует порядок фильтрации с 0 и 128 правилами и проверяет
восстановление после серии отправок без приёма. В парных замерах 128 и 1408 байт порог размера
кадра включает и пропускает запись в кольцо. Разность включает копирование, публикацию или
учёт пропуска. `mean_recv_ns` измеряет время вызова `recv` в обычных фазах. В фазе перегрузки
задержка включает намеренное ожидание до начала вычитывания сокета. JSON содержит отдельно
потери сокета, перезаписи слотов и счётчик потерь ядра. Измерения ВМ включают планирование и
сокетный обмен. PST и SOM измеряет отдельный `capture_benchmark`.

`detection_evaluation` генерирует данные локально с seed 1729 без записей реального трафика.
Каждая из четырёх групп содержит 24 раздельных сеанса. Группы используются для обучения, подбора
порога, оценки и оценки при сдвиге профиля. Указаны SHA-256 входа, версия восьми признаков и окно
20 пакетов. Метрики ложных тревог привязаны к синтетической длительности окна 2 с. Задержка
измеряется по первому обнаруженному окну в положительном сеансе. Предложенные правила считают
один критерий на сеанс в режиме наблюдения. Данные разделяют несколько предзаданных профилей.
Для оценки переносимости на реальные сети нужны независимые данные и разрешение на их использование.

## Порог покрытия ветвей исходного кода

Порог 80% проверяет `llvm-cov` по ветвям, сопоставленным с выражениями в исходниках пользовательских компонентов. Нужны Clang, `llvm-profdata` и `llvm-cov` одной версии. Сборку с этими счётчиками держите в отдельном каталоге.

```sh
cmake -S . -B build/branches -DCMAKE_CXX_COMPILER=clang++ \
  -DBUILD_TESTING=ON -DKOHMAR_COVERAGE=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build/branches
python3 tests/run_branch_coverage.py build/branches
```

Для Ninja Multi-Config добавьте `--config Debug` к сборке и скрипту. Скрипт запускает CTest, объединяет свежие профили и завершает работу с ошибкой, если покрытие ветвей ниже 80%. HTML-отчёт находится в `build/branches/branch-coverage/html/index.html`. Проверки с меткой `kernel` запускаются на стенде по инструкции ниже.

На ревизии `4219c14` с Clang/LLVM 23.1.2 покрытие выросло с 1175 из 1870 ветвей (62,83%) до 1540 из 1870 (82,35%). Сценарии дополнительно проверяют выбор и дообучение TCP-предикторов, границы локальных IPv4-диапазонов, циклическое чтение кольца устаревшим приёмником, отказы запуска демона, обмен по TCP на loopback и сохранение правил с разными протоколами.

При объединении бинарников LLVM 23.1.2 предупреждает о записях с нулевым хешем для некоторых встроенных функций из заголовков. Измеренные записи всех десяти функций из этих предупреждений присутствуют в отчёте.

После регрессионных исправлений LLVM 23.1.6 показал покрытие 1555 из 1902 ветвей (81,76%). При формировании отчёта LLVM выдал предупреждение о несовпадающих данных профиля для 67 функций.

После исправлений ревизии `c271221` тот же скрипт измерил 1811 из 2233 ветвей (81,10%). LLVM выдал предупреждение о несовпадающих данных профиля для 102 функций. В обычной сборке и в сборке с ASan и UBSan прошли все 18 наборов CTest. Сценарии редактирования правил отдельно проверены с включённым LeakSanitizer и платформой Qt `minimal`.

После исправлений аудита `eb8a924` LLVM 23.1.6 измерил 3034 из 3787 ветвей (80,12%) и 6302 из 6808 строк (92,57%). В отчёт вошли профили Ninja Multi-Config Debug и профиль `test_common` из ВМ. LLVM предупредил о несовпадающих данных профиля для 106 функций.

## Сопоставимый отчёт GCC и gcovr

Для этого измерения нужны GCC и gcovr. GCC учитывает переходы, созданные компилятором, включая обработку исключений. Используйте новый каталог сборки для каждого замера.

```sh
cmake -S . -B build/coverage -DBUILD_TESTING=ON -DKOHMAR_COVERAGE=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build/coverage
ctest --test-dir build/coverage --output-on-failure
gcovr --root . --filter '^(ADS|Application|Capture|Detection|KernelAbi|Platform|Policy|Runtime|PST|SOM|drvctl|tests/support)/' \
  --object-directory build/coverage --txt \
  --html-details build/coverage/index.html \
  --json-summary build/coverage/summary.json build/coverage
```

В отчёт входят исходники, собранные из этих каталогов. Отчёт ядра требует инструментированного тестового ядра и собирается отдельно.

Исторические замеры до исправлений выполнены на Linux x86-64 с GCC 16.2.1 и Qt 5.15.18.

| Метрика gcovr | Базовый замер | После интеграционных тестов | Замер до аудита `eb8a924` |
| --- | ---: | ---: | ---: |
| Строки | 3429 / 5063 (67,7%) | 3920 / 5063 (77,4%) | 4504 / 5063 (89,0%) |
| Функции | 302 / 358 (84,4%) | 314 / 358 (87,7%) | 330 / 358 (92,2%) |
| Ветви | 2883 / 7546 (38,2%) | 3281 / 7546 (43,5%) | 3923 / 7546 (52,0%) |

| Компонент | Строки в базовом замере | Строки после интеграционных тестов | Строки в замере до аудита `eb8a924` |
| --- | ---: | ---: | ---: |
| ADS | 991 / 1399 | 1126 / 1399 | 1237 / 1399 |
| Common (исторический каталог) | 1711 / 2873 | 2067 / 2873 | 2540 / 2873 |
| PST | 405 / 460 | 405 / 460 | 405 / 460 |
| SOM | 204 / 211 | 204 / 211 | 204 / 211 |
| drvctl | 118 / 120 | 118 / 120 | 118 / 120 |

Порядок выбора базы до инициализации проверяет `ctest --test-dir build/tests -N -R '^test_ads_paths$'`,
затем `ctest --test-dir build/tests -R '^test_ads_paths$' --output-on-failure`. Сценарий
`test_adsd_install` проверяет инициализацию ресурсов установленной службы, запуск
из постороннего каталога и повторное открытие существующей базы.

## Запуск на стенде netfilter

Используйте одноразовую Linux ВМ и запуск от root внутри гостя. Зафиксируйте `uname -r` ВМ и соберите все артефакты из одного снимка исходников. Сохраните логи Kbuild, тестов и выгрузки модуля. Соберите `netfilter` с заголовками ядра ВМ и `drvctl`, включите loopback и подготовьте в рабочем каталоге drvctl файл `module.conf` с абсолютным путём к каталогу модуля:

```ini
path_to_ads_drv=/path/to/netfilter
iface=lo
sniffer=on
drop_packets=off
sniffer_memory_map_size=8192
min_packet_size=0
logging=off
```

Загрузите модуль через `./ads_drvctl start --lab`. Соберите модуль-фикстуру для проверки длины IPv4 командой `make -C /lib/modules/$(uname -r)/build M="$PWD/tests/kernel" modules` из корня репозитория. Переменная `KOHMAR_IPV4_TEST_MODULE` позволяет указать абсолютный путь к собранному `ads_ipv4_test.ko`.

Соберите тестовую конфигурацию с `-DKOHMAR_NETFILTER_STAND=ON` и запустите `ctest --test-dir build/tests -L kernel --output-on-failure` в ВМ. Переменная `KOHMAR_DRVCTL_DIR` указывает каталог с `ads_drvctl` и его `module.conf`. Укажите путь к собранному `ADS` в `KOHMAR_POLICY_LOADER` для проверки запуска со временной SQLite. Вручную можно выполнить `python3 tests/test_netfilter_stand.py -v` и `build/tests/tests/receiver_ring_test live` из корня проекта. Первый тест перезапускает модуль и временно меняет MTU loopback. Второй сверяет правило с реальным ядром после потери подтверждений и очищает флаги готовности перед проверкой кольца. После проверок выгрузите модуль через `./ads_drvctl stop --lab`.

Используйте ADS и модуль из одной ревизии. Для операций управления правилами требуется `CAP_NET_ADMIN`. При `drop_packets=off` модуль начинает работу без блокировок. После публикации политики её владелец может включить фильтрацию командой `ENABLE_PROTECTION_COMMAND`. Сценарий `python3 tests/test_netfilter_stand.py -v -k monitoring_passes` проверяет в ВМ доставку и захват UDP при переключении между мониторингом и защитой.

## Оценка датасетов и полный тракт

С `-DKOHMAR_BUILD_EVAL=ON` доступны `test_ads_eval`, `test_eval_parity` и
`test_dataset_evaluation`. Они проверяют файловый экспорт, совпадение штатных оценок
и адаптеры разметки на синтетических данных. [CLI и форматы отчётов](../docs/DATASET-EVALUATION.md)

Отдельный сценарий службы на одноразовой ВМ использует временную политику, семейство
Netlink и синтетические UDP-датаграммы на loopback. Укажите каталог модуля ядра,
собранного из той же ревизии. Стартуйте со снятым модулем.

```sh
python3 tests/test_adsd_vm.py --bin-dir build/tests \
  --module-dir netfilter --launcher tools/project_lifecycle.py
```

Сценарий регистрируется в CTest с `-DKOHMAR_NETFILTER_STAND=ON` и
`-DKOHMAR_ADSD_VM_MODULE_DIR=/absolute/module-directory`. Выполняйте `test_adsd_vm`
отдельно, когда остальные тесты стенда не держат загруженный модуль.

```sh
ctest --test-dir build/tests -N -R '^test_adsd_vm$'
ctest --test-dir build/tests -R '^test_adsd_vm$' --output-on-failure
python3 tests/netfilter_capture_benchmark.py --application build/tests/tests/receiver_ring_test --repeat 2
```

Для сквозной проверки укажите `--device-config /path/to/device.json --hold-seconds 90`.
Зарегистрируйте сертификат гостя и ограничьте его сеть подключением к тестовому
HTTPS listener. Запустите Spring Boot после строки `"blocked": true` и проверьте
исходную тревогу, номер правила и статус в браузере.

### Режимы Firewall в отдельной ВМ

Соберите `ADS`, `adsd`, `ads_drvctl` и модуль из одной ревизии для ядра гостя.
Загрузите одноразовую ВМ с параметром ядра `kohmar_firewall_study=1` и выгруженным
`ads_netfilter`. Заблокируйте выход в рабочую сеть. Подключите устройство к
тестовому Java-серверу по выделенному HTTPS-пути с собственным сертификатом.
Предоставьте гостю и браузерной проверке общий каталог для независимых запросов
на чтение состояния и передачу шести тестовых UDP-датаграмм.

Укажите полномочия оператора на одну ВМ и зарегистрируйте на сервере
`kohmar.firewall-lab.device`, `kohmar.firewall-lab.stand`,
`kohmar.firewall-lab.build` с SHA-256 `adsd` и `kohmar.firewall-lab.transport`
со значением `T01` или `T02`. Установите `kohmar.firewall-lab.approved=true`
после проверки обмена с загруженным модулем. Состояние стенда доступно
из «Экспериментов» при подтверждённой привязке к устройству.

В госте используйте пути к собранным файлам и тестовой конфигурации устройства.

```sh
python3 tests/firewall_study_guest.py --bin-dir build/tests \
  --module-dir netfilter --launcher tools/project_lifecycle.py \
  --device-config /secure-test/device.json --output /vm-control
```

На хосте запустите Chromium через Playwright после подготовки сервера. Первые
три аргумента указывают адрес сервера, ID устройства и тот же каталог управления.
Четвёртый аргумент указывает существующий каталог доказательств.

```sh
KOHMAR_TEST_STAND_APPROVED=true node web/tests/firewall_vm_browser.cjs \
  https://127.0.0.1:9458 firewall-lab build/vm-control build/vm-evidence
```

Проверка создаёт и удаляет правило через браузер. Команды измеряемого пути
идут через зарегистрированное устройство. Гостевой контроль считывает SQLite,
Netlink и счётчики отдельно и отправляет UDP только через созданную пару `veth`.
Для проверок отката установите `KOHMAR_TEST_STAND_FAULTS=true` и
`KOHMAR_TEST_STAND_LOG` с путём к журналу тестового Java-сервера. Для каждой
сессии гостя запускайте `python3 web/tests/firewall_vm_relay.py 9458 build/vm-control/disconnect`.
Ретранслятор закрывает сессии и отклоняет новые подключения, пока существует
файл `disconnect`. Доступ к каталогу управления сохраняется независимо от
состояния транспорта.

### Отчёт стенда без модуля ядра

Для локальной проверки достаточно Python. Фикстура использует отдельный
процесс-приёмник и приватный канал. События устройства и ядра моделируются.
Из корня проекта выполните команды, указав новые каталоги для каждого запуска.

```sh
manifest=tests/fixtures/firewall-live-stand/manifest.json
stand=build/firewall-live-stand/example
mkdir -p "$(dirname "$stand")"
python3 tools/firewall_live_stand.py validate "$manifest"
python3 tools/firewall_live_stand.py run-fixture "$manifest" "$stand"
python3 tools/firewall_live_stand.py analyze "$stand/firewall-manifest.json" \
  "${stand}-recalculated" "$stand/firewall-input.jsonl"
cmp "$stand/firewall-live.json" "${stand}-recalculated/firewall-live.json"
ctest --test-dir build/firewall-live-stand --no-tests=error --output-on-failure \
  -R '^test_firewall_live_stand$'
```

Фикстура даёт 6 доставленных, 4 подтверждённо заблокированных и 2
неопределённых сообщения. В сводке `ordinary.blocked` равно 1, `ordinary.known`
равно 5. Для `--fault timeout`, `--fault exit` и `--fault sender` используйте
отдельные каталоги.
Код выхода 1 означает, что опубликован неполный результат, код 2 указывает
на ошибку входа или вывода. Повтору назначьте новый `run_id` и, при необходимости,
ссылку `retry_of` на прежнюю попытку.

Для результата гостевой проверки `analyze --guest-receipt` читает
`observations` из `response-*.json`. Манифест должен соответствовать ID
сообщений и загрузке гостя. Опция `--additional` принимает JSONL наблюдений
устройства или ядра. Снимки счётчиков гостевого ответа остаются агрегатными
доказательствами. Импорт в браузере проверяет `firewall-live-report.spec.ts`.
[Формат и единицы](../docs/DATASET-EVALUATION.md#отчёт-испытательного-стенда-firewall)

## Браузер и сервер

```sh
(cd web/server && ./gradlew --no-daemon check bootJar)
npm --prefix web/frontend ci
npm --prefix web/frontend run build
(cd web/frontend && npx playwright install chromium)
(cd web/frontend && KOHMAR_TEST_ADS_EVAL="$PWD/../../build/tests/ads_eval" \
  KOHMAR_TEST_DEVICE_LINK="$PWD/../../build/tests/tests/test_device_link" npm test)
```

Gradle проверяет backend на встроенном PostgreSQL и сохраняет отчёт JaCoCo в
`web/server/build/reports/jacoco/test/html/index.html`. Команда `npm test` поднимает
временный контейнер PostgreSQL 17. Playwright запускает HTTPS Spring Boot на loopback
с отдельной схемой базы, каталогом и временными сертификатами. Для установленного
Chrome можно передать `KOHMAR_CHROMIUM`. Проверки
без артефакта пропускают сценарии, требующие соответствующего нативного запуска.
Сценарий [firewall.spec.ts](../web/frontend/tests/firewall.spec.ts) переключает режимы через
браузер, проверяет отмену подтверждения, отказ при выгрузке модуля и запуск из полной
остановки. Он использует `test_device_link` с файловым кольцом и фикстурой Netlink,
а при остановленной службе — HTTPS-клиент диспетчера запуска.
Сценарии [operations.spec.ts](../web/frontend/tests/operations.spec.ts) проверяют графики,
переход к диагностике с клавиатуры, временную паузу, прогноз для IPv4-подсети,
изменение порядка правил, разбор тревог, экспорт CSV и открытие SSE.
На устройстве ход таймера и потерю подтверждения проверяет `test_device_link`.
Для проверки таймера, команд и обновления SQLite выполните
`ctest --test-dir build/tests -R '^test_(device_link|device_commands|sqlite_policy)$' --output-on-failure`.
На изолированной ВМ сценарий `test_monitoring_passes_and_captures_udp_until_protection_resumes`
проверяет решения по UDP, счётчики, смену подсети и выключение отдельного правила.

CI передаёт оба артефакта отдельной задачей. [Веб-проверки CI](../.github/workflows/web.yml) ·
[Приёмка миграции](../docs/WEB-MIGRATION-RESULTS.md)

### Исходный обмен Java и C++

Для [паспорта этапа 00](../docs/JAVA-CPP-BASELINE.md) после сборки устройства, сервера
и фронтенда выполните из корня проекта на свободных локальных портах 9443 и 9444

```sh
(cd web/frontend && KOHMAR_TEST_ADS_EVAL="$PWD/../../build/tests/ads_eval" \
  KOHMAR_TEST_DEVICE_LINK="$PWD/../../build/tests/tests/test_device_link" \
  npm test -- interaction-baseline.spec.ts --output ../../build/interaction-evidence/00/replay)
```

Для повторного запуска укажите новый каталог вывода, Playwright очищает его перед стартом.
В подкаталоге теста появятся mobile.png, confirmed.png и v1.json. Сверяйте порядок и ID
событий по проверкам [сценария](../web/frontend/tests/interaction-baseline.spec.ts).
В JSON остаются только номера и типы событий, статусы аудита и относительные времена,
методы и маршруты запросов браузера. Интервалы в traffic и audit имеют разные начала.
Тест теряет ответ на уже принятый сервером POST и проверяет восстановление по тому же
идентификатору без второй отправки. Проверка не требует загруженного модуля.

### Контракт исследования v1

[Правила формата и генератора](../contracts/benchmark/v1/README.md).
Из корня проекта после настройки CMake с BUILD_TESTING=ON проверьте оба чтения
и заново создайте эталоны во временной копии. Тесты не запускают службу устройства.

```sh
cmake --build build/tests --target test_benchmark_contract
ctest --test-dir build/tests -R '^test_benchmark_contract$' --no-tests=error --output-on-failure
(cd web/server && ./gradlew --no-daemon test --tests '*ContractTest')
python3 - <<'PY'
import filecmp, pathlib, shutil, subprocess, sys, tempfile
source = pathlib.Path('contracts/benchmark/v1')
with tempfile.TemporaryDirectory() as work:
    target = pathlib.Path(work)
    for name in ('reference.py', 'profile.json', 'request.json'):
        shutil.copy(source / name, target / name)
    subprocess.run([sys.executable, target / 'reference.py'], check=True)
    for file in source.iterdir():
        if file.suffix in {'.json', '.invalid'} and file.name not in {'schema.json', 'self-check.json'}:
            assert filecmp.cmp(file, target / file.name, shallow=False), file
PY
```

Для проверки обратной совместимости выполните также [браузерный набор](#браузер-и-сервер)
с обоими нативными файлами. Тесты experiments.spec.ts охватывают как сформированные
вычислителем отчёты, так и загружаемые JSON и JSONL.

## Пересчёт измерений

Из корня после настройки CMake с BUILD_TESTING выполните следующие команды.
Для калибровки наблюдателя установите зависимости через `npm --prefix web/frontend ci`
и укажите исполняемый файл Chromium. Без KOHMAR_CHROMIUM потребуется Chromium из Playwright.

```sh
ctest --test-dir build/tests -R '^test_benchmark_recalculation$' --no-tests=error --output-on-failure
(cd web/server && ./gradlew --no-daemon test --tests '*MeasurementTest' --rerun)
python3 tools/check_interaction.py contracts/benchmark/v1/metrics --actual web/server/build/measurements
KOHMAR_CHROMIUM=/usr/bin/google-chrome node web/frontend/tests/calibrate-observer.mjs
```

[Методика и допуски](../contracts/benchmark/v1/metrics/README.md).
CTest проверяет зафиксированные отчёты, второй запуск Python сравнивает независимый
расчёт с фактическим результатом Java. Для повторной калибровки принудительно выполняйте
задачу test. Файл calibration.json создаётся в web/server/build/measurements.
Скрипт Chrome выводит отдельный JSON в stdout.

## Локальные агенты

[Назначение, протокол и бюджеты](../benchmark/README.md).
Из корня на Linux с JDK 25 выполните команды ниже. Каталог вывода должен быть
доступен только оператору стенда. Для дополнительной диагностической проверки
настройте CMake с пресетом asan-ubsan и тем же параметром KOHMAR_BUILD_BENCHMARK.

```sh
(cd web/server && ./gradlew --no-daemon agentJar check bootJar)
cmake -S ADS -B build/tests -DBUILD_TESTING=ON -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_EVAL=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build/tests
ctest --test-dir build/tests -R '^test_benchmark_agents$' --no-tests=error --output-on-failure
python3 tools/run_interaction.py --build-dir build/tests --output build/agent-checks
```

По умолчанию KOHMAR_BUILD_BENCHMARK отключён. Общий тест контракта не требует JAR.
Проверка агентов использует только отдельные дочерние процессы, временные файлы и
случайные порты loopback. Успешная самопроверка выдаёт complete и пять проверенных
обменов каждой роли. Сохраните оба паспорта и итоговый файл в каталоге попытки.

## Опрос T01

[Что именно измеряют агенты](../benchmark/README.md#t01-опрос-по-https-с-json).
Требуются зависимости [локальных агентов](#локальные-агенты), OpenSSL, Docker с
PostgreSQL 17 и [тестовая среда веба](#браузер-и-сервер). В каталоге build/interaction-release
включите исследования и Release. Используйте свободные порты 9443 и 9444.

```sh
(cd web/server && ./gradlew --no-daemon agentJar check bootJar)
cmake -S ADS -B build/interaction-release -DBUILD_TESTING=ON -DKOHMAR_BUILD_EVAL=ON -DKOHMAR_BUILD_BENCHMARK=ON -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build/interaction-release
root=$(mktemp -d)
export KOHMAR_TEST_DEVICE_LINK="$PWD/build/interaction-release/tests/test_device_link"
export KOHMAR_TEST_ADS_EVAL="$PWD/build/interaction-release/ads_eval"
(cd web/frontend && npm test -- --output "$root/reference" t01-reference.spec.ts)
KOHMAR_T01_EVIDENCE="$root/runs" ctest --test-dir build/interaction-release -R '^test_benchmark_t01$' --no-tests=error --output-on-failure
python3 tools/check_t01.py "$(find "$root/reference" -name reference.json -print -quit)" "$root/runs"
```

Укажите KOHMAR_CHROMIUM при использовании системного Chrome. Каталог root содержит
эталон и отдельные результаты семи попыток. Для каждой повторной проверки создавайте
свежий каталог. Тест в Playwright запускает штатный клиент, теряет ответы за
прокси и сверяет через публичный API сохранённые события и результаты двух команд.
При запуске вне набора тестов укажите профиль, период и повтор.

```sh
python3 tools/run_interaction.py --build-dir build/interaction-release --output build/t01 --profile poll-v1 --repeat 0
python3 tools/run_interaction.py --build-dir build/interaction-release --output build/t01 --profile controlled --period-ms 500 --command
```

## Веб в Docker

Проверка собирает образ, создаёт временные сертификаты, запускает отдельный проект
Compose и проверяет HTTPS, mTLS и три режима экспериментов. Сценарий заполняет том
файлами старой версии, выводит их из употребления после импорта, проверяет историю,
порядок команд и чтение отчёта. После пересоздания обоих контейнеров он проверяет
сохранённый отчёт и отсутствие повторной тревоги. Для
запуска нужны Docker Engine, Compose, Python 3 и OpenSSL. Из корня репозитория
выполните `python3 web/tests/test_docker.py`.

Для CTest включите `-DKOHMAR_WEB_DOCKER_TESTS=ON` в профиле с `-DBUILD_TESTING=ON`,
затем выполните `ctest --test-dir build/tests -R '^test_web_docker$' --output-on-failure`.
[Запуск веба в Docker](../docs/WEB-OPERATIONS.md#запуск-веб-интерфейса-в-docker)

## Хранение и API исследований

[HTTP-контракт и настройки стенда](../benchmark/README.md#api-исследований).
Соберите Release и оба агента по разделу [опрос T01](#опрос-t01).
Для проверок с агентами передайте абсолютный путь к сборке. Без переменной Gradle
не создаёт динамические тесты стенда. Для приёмки убедитесь в наличии сценариев
`real primary data and recovery`, `cancel active groups`, `concurrent start and queue quota`,
`durable boundaries and lost acknowledgements` и `corruption before registration` в XML.
Тестовый диспетчер вызывается явно, в запущенном JAR работает обычная очередь.

```sh
export KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/interaction-release"
(cd web/server && ./gradlew --no-daemon agentJar)
(cd web/server && ./gradlew --no-daemon test --tests '*Study*Test' --rerun)
(cd web/server && ./gradlew --no-daemon check bootJar)
```

Для проверки перехода с двух первых changeset используйте JAR, собранный командой
`./gradlew --no-daemon bootJar` в web/server ревизии `aab2605`, и сохраните его
перед пересборкой. Для регулярной проверки повторного запуска можно опустить
KOHMAR_TEST_PREVIOUS_SERVER. Сценарий использует временные сертификаты, Docker,
PostgreSQL 17 и порты 9443 и 9444. Временная копия раннего отчёта удаляется через API.
Подготовьте браузер по [инструкции](#браузер-и-сервер).

```sh
export KOHMAR_TEST_PREVIOUS_SERVER="$PWD/build/interaction-evidence/05/api/before.jar"
(cd web/frontend && npm test -- study-upgrade.spec.ts)
```

## Интерфейс исследований

Понадобятся [агенты и JAR](#хранение-и-api-исследований), Node из
[.node-version](../web/frontend/.node-version), Docker и Chromium.
Для системного Chrome укажите путь в KOHMAR_CHROMIUM. Из корня репозитория
запустите проверку на свободных 9443 и 9444.

```sh
export KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/interaction-release"
export KOHMAR_TEST_ADS_EVAL="$KOHMAR_TEST_INTERACTION_BUILD/ads_eval"
export KOHMAR_TEST_DEVICE_LINK="$KOHMAR_TEST_INTERACTION_BUILD/tests/test_device_link"
export KOHMAR_UI_EVIDENCE="$PWD/build/interaction-evidence/06/ui"
npm --prefix web/frontend ci
npm --prefix web/frontend run build
(cd web/frontend && npm test -- interaction-study.spec.ts)
(cd web/frontend && npm test)
```

Без переменной KOHMAR_TEST_INTERACTION_BUILD в `interaction-study.spec.ts`
проверяется вход в файловый режим и сообщение о недоступности агента. С ней
регистрируются сценарии живых прогонов. Дополнительные тесты зависят от
переменных транспорта и доступности его агента. Для короткого прогона с базовым
`benchmark_agent` укажите `-g 'T01 example'`.
В изолированном профиле без устройства тесты поднимают JAR, проверяют разрыв
SSE, отложенный ответ, загрузки, навигацию с клавиатуры, 360 и 1280 пикселей,
остановку и повторное открытие по ID. Измерение влияния вкладки пишет tab-load.json.
Используются реальные процессы и отдельный контрольный GET состояния раз в секунду
при обоих режимах. Снимки и журнал путей без заголовков авторизации хранятся
в KOHMAR_UI_EVIDENCE. Время CPU процесса Spring рассчитывается по разности utime и
stime из /proc/PID/stat с делением суммы приращений на CLK_TCK. Агентам эти
затраты не приписываются. Одна пара показывает наблюдавшиеся значения и
пригодна только для функциональной проверки.

Регрессия интерфейса охватывает навигацию «Обзор», «Тревоги», «Управление»,
«Модели», «Аналитика», «Эксперименты», клавиатурный фокус, состояние снимка
при потере связи, команды записи и пропуски в истории.
[Журнал приёмки редизайна](../docs/WEB-UI-REDESIGN-ACCEPTANCE.md)

## Матрица и продолжение

Соберите [агенты и сервер](#опрос-t01), настройте браузер и переменные по разделу
[интерфейса исследований](#интерфейс-исследований). Для проверки изменения CPU нужны
Linux, taskset и разрешение привязать дочерний процесс к первому доступному CPU.
Условия запуска, порядок и правило отбора приведены в [описании матриц](../benchmark/README.md#матрицы-и-воспроизведение).

```sh
export KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/interaction-release"
export KOHMAR_UI_EVIDENCE="$PWD/build/interaction-evidence/07/matrix"
(cd web/server && ./gradlew --no-daemon test --tests '*Study*Test' --max-workers=2)
(cd web/server && ./gradlew --no-daemon agentJar check bootJar --max-workers=2)
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'matrix pauses')
```

StudyMatrixTest проверяет эталонный расчёт 200 вариантов и 2 000 прогонов
за 660 000 с фаз. Это проверка вычислений. В StudyApiTest проверьте наличие
динамических тестов paired profiles preserve frozen order, competing lease and
stale generation и reproduction and immutable origins. В браузере выполняется
реальная короткая матрица. После паузы и продолжения тест останавливает свой
координатор на шестом прогоне, перезапускает его с тем же томом и базой,
продолжает через карточку и сравнивает записи первых пяти прогонов. В matrix.json
должно быть 12 результатов, 13 попыток и два одинаковых хеша входа шестого
прогона. Проверьте снимки matrix-preview.png, interrupted.png, derived-360.png
и cpu-difference.png в каталоге KOHMAR_UI_EVIDENCE.

Для дополнительной проверки миграции с одновариантных исследований соберите
сервер из коммита 8eee42f. Первую переменную из раздела миграции можно оставить,
если нужно пройти обе версии. Из корня репозитория запустите следующие команды
при готовых текущих сборках и окружении браузера.

```sh
mkdir -p build/interaction-pre-matrix
git archive 8eee42f web/server contracts/benchmark/v1 | tar -xf - -C build/interaction-pre-matrix
(cd build/interaction-pre-matrix/web/server && ./gradlew --no-daemon bootJar --max-workers=2)
export KOHMAR_TEST_SINGLE_SERVER="$PWD/build/interaction-pre-matrix/web/server/build/libs/kohmar-web-1.0.0.jar"
(cd web/frontend && npm test -- study-upgrade.spec.ts)
```

Первая версия без матриц создаёт исследование и принимает 2 × 100 сообщений.
При переходе на новую версию сохраняются сводки, параметры и оба журнала,
поле proof остаётся пустым. Для обычных тестов без перехода между версиями
снимите KOHMAR_TEST_PREVIOUS_SERVER и KOHMAR_TEST_SINGLE_SERVER.

Тест two thousand repeats under one study проверяет план из 2 000 прогонов
под одним ID в PostgreSQL, исполнение первого, отмену оставшихся и целостность
сводки. Нужен том с доступными 8 552 448 000 байтами для предварительной проверки
места. Передача больших планов обоим агентам проверяется отдельно в CTest.

```sh
ctest --test-dir build/interaction-release -R '^test_benchmark_agents$' --no-tests=error --output-on-failure
```

## Измерения кодеков

Для K03 используйте заголовки msgpack-cxx 7.0.0 из
[релиза msgpack-c](https://github.com/msgpack/msgpack-c/releases/tag/cpp-7.0.0).
SHA-256 архива исходников
`070881ebea9208cf7e731fd5a46a11404025b2f260ab9527e32dfcb7c689fbfc`.
Java-агент использует msgpack-core 0.9.12, SHA-256 JAR
`261e78e32227d298f25c328aecd532a789d487d8073f97ba9b6aa6dbe41a2be3`.
Для независимой сверки байтов установите Python `msgpack==1.2.4`.

```sh
b="$PWD/build/codec-messagepack"
cmake -S ADS -B "$b" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON \
  -DKOHMAR_BUILD_MSGPACK=ON -DMSGPACK_CXX_INCLUDE_DIR=/path/to/msgpack-cxx/include
cmake --build "$b" --target benchmark_agent benchmark_codec benchmark_codec_msgpack
(cd web/server && KOHMAR_MSGPACK=1 ./gradlew --no-daemon agentJar bootJar)
ctest --test-dir "$b" -R '^test_benchmark_codec_(json|msgpack)$' --no-tests=error --output-on-failure
(cd web/server && KOHMAR_MSGPACK=1 KOHMAR_TEST_MSGPACK=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  ./gradlew --no-daemon test --tests '*InstalledCodecsTest')
(cd web/frontend && KOHMAR_TEST_CODECS=1 KOHMAR_TEST_MSGPACK=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  npm test -- --grep 'K03 codec runs|MessagePack and JSON')
```

Для пересчёта пары передайте `tools/check_codecs.py --paired --candidate K03`
каталоги K01 и K03 из одного исследования. Сравнение использует одинаковый
вход, номер повтора, условия стенда, язык и операцию.

Для K04 требуется Qt Core с потоковым CBOR. Java использует CBOR 4.5.5
(SHA-256 `fcf4af95ac51c64553387aeb67ea51ed52b8782595ef8bdb3618fec0f322e8ff`),
numbers 1.8.2 (`ed894dcb68b9aa22320d6813950d8321d4f82c2c78e68770a443df33e36bdd4e`)
и datautilities 1.1.0 (`9afa371db3083782216e63e706d83a50d19c7e8db74af47e7339c419380f82bb`).
Для независимой сверки установите Python `cbor2==5.9.0`.

```sh
b="$PWD/build/codec-cbor"
cmake -S ADS -B "$b" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON -DKOHMAR_BUILD_CBOR=ON
cmake --build "$b" --target benchmark_agent benchmark_codec benchmark_codec_cbor
(cd web/server && KOHMAR_CBOR=1 ./gradlew --no-daemon agentJar bootJar)
ctest --test-dir "$b" -R '^test_benchmark_codec_(json|cbor)$' --no-tests=error --output-on-failure
(cd web/server && KOHMAR_CBOR=1 KOHMAR_TEST_CBOR=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  ./gradlew --no-daemon test --tests '*InstalledCodecsTest')
(cd web/frontend && KOHMAR_TEST_CODECS=1 KOHMAR_TEST_CBOR=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  npm test -- --grep 'K04 codec runs|CBOR and JSON')
```

Для пары K01/K04 используйте `tools/check_codecs.py --paired --candidate K04`.

Для K05 соберите [FlatBuffers 25.2.10](https://github.com/google/flatbuffers/releases/tag/v25.2.10).
SHA-256 архива исходников `b9c2df49707c57a48fc0923d52b8c73beb72d675f9d44b2211e4569be40a7421`,
Java JAR `587bd6c31cda747587493a113bec8602d3a0b0ca579b2b1b838ef71b19e6525d`.
Укажите префикс установки заголовков и `bin/flatc`.

```sh
b="$PWD/build/codec-flatbuffers"
sdk=/path/to/flatbuffers-25.2.10
cmake -S ADS -B "$b" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON \
  -DKOHMAR_BUILD_FLATBUFFERS=ON -Dflatbuffers_DIR="$sdk/lib/cmake/flatbuffers"
cmake --build "$b" --target benchmark_agent benchmark_codec benchmark_codec_flatbuffers
(cd web/server && KOHMAR_FLATBUFFERS_SDK="$sdk" ./gradlew --no-daemon agentJar bootJar)
ctest --test-dir "$b" -R '^test_benchmark_codec_(json|flatbuffers)$' --no-tests=error --output-on-failure
(cd web/server && KOHMAR_FLATBUFFERS_SDK="$sdk" KOHMAR_TEST_FLATBUFFERS=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  ./gradlew --no-daemon test --tests '*InstalledCodecsTest')
(cd web/frontend && KOHMAR_TEST_CODECS=1 KOHMAR_TEST_FLATBUFFERS=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  npm test -- --grep 'K05 codec runs|FlatBuffers and JSON')
```

Для пары K01/K05 используйте `tools/check_codecs.py --paired --candidate K05`.
Пары сравнивают общие операции. Данные `validate` и `read_fields` проверяются в
отдельном отчёте K05.

Для K06 используйте Cap’n Proto C++ 1.1.0 и Java 0.1.16. SHA-256 исходных архивов
`07167580e563f5e821e3b2af1c238c16ec7181612650c5901330fa9a0da50939` и
`904525c4433fb1779bbc4face11887b016f949f1b019755b1886c5f367f4c091`.
SHA-256 Java runtime JAR `ae5a19b57b78d9e90cd6bb58882438d3d3c1cd112b2c6c9018a799e939676a94`.
Установите `capnp`, `capnpc-c++`, заголовки и CMake package в один SDK.
Из дерева capnproto-java соберите `capnpc-java` и `capnp/java.capnp` в тот же SDK.

```sh
b="$PWD/build/codec-capnp"
sdk=/path/to/capnp-sdk
export PATH="$sdk/bin:$PATH"
export PKG_CONFIG_PATH="$sdk/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
make -C /path/to/capnproto-java-0.1.16 CXX_FLAGS="-std=c++20 $(pkg-config capnp --cflags --libs)"
make -C /path/to/capnproto-java-0.1.16 install PREFIX="$sdk"
cmake -S ADS -B "$b" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON \
  -DKOHMAR_BUILD_CAPNP=ON -DCapnProto_DIR="$sdk/lib/cmake/CapnProto"
cmake --build "$b" --target benchmark_agent benchmark_codec benchmark_codec_capnp
(cd web/server && KOHMAR_CAPNP_SDK="$sdk" ./gradlew --no-daemon agentJar bootJar)
ctest --test-dir "$b" -R '^test_benchmark_codec_(json|capnp)$' --no-tests=error --output-on-failure
(cd web/server && KOHMAR_CAPNP_SDK="$sdk" KOHMAR_TEST_CAPNP=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  ./gradlew --no-daemon test --tests '*InstalledCodecsTest')
(cd web/frontend && KOHMAR_TEST_CODECS=1 KOHMAR_TEST_CAPNP=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  npm test -- --grep 'K06 codec runs|Cap.n Proto and JSON')
```

Для пары K01/K06 используйте `tools/check_codecs.py --paired --candidate K06`.

K07 собирается с остальными целями `KOHMAR_BUILD_CODECS` и в штатном `agentJar`.
Дополнительный компилятор схем или runtime для формата не требуется.

```sh
b="$PWD/build/codec-binary"
cmake -S ADS -B "$b" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=ON -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON
cmake --build "$b" --target benchmark_agent benchmark_codec benchmark_codec_binary
(cd web/server && ./gradlew --no-daemon agentJar bootJar)
ctest --test-dir "$b" -R '^test_benchmark_codec_(json|binary)$' --no-tests=error --output-on-failure
(cd web/server && KOHMAR_TEST_CODECS=1 KOHMAR_TEST_BINARY=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  ./gradlew --no-daemon test --tests '*StudyApiTest.realCodecs')
(cd web/frontend && KOHMAR_TEST_CODECS=1 KOHMAR_TEST_BINARY=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  npm test -- --grep 'K07 codec runs|Binary v1 and JSON')
```

Для пары K01/K07 используйте `tools/check_codecs.py --paired --candidate K07`.
Скрипт сверяет байты обеих сторон с записью по схеме `binary-v1.json`.

Чтобы проверить всю серию, соберите K01–K07 в одном каталоге. В форме
«Сериализация» выберите «Все форматы», корпус «Тревога», размер 256 и два повтора.
Скачайте файлы принятых попыток в отдельные каталоги каждого прогона. Вместо
ручного сохранения их можно получить браузерным тестом.

```sh
export KOHMAR_TEST_ALL_CODECS=1
export KOHMAR_UI_EVIDENCE="$PWD/build/interaction-evidence/16/final/browser"
(cd web/frontend && npm test -- --grep 'all seven codecs share one corpus')
python3 tools/check_codecs.py --all "$KOHMAR_UI_EVIDENCE"/all-live/*
python3 tools/codec_channel.py --build "$KOHMAR_TEST_INTERACTION_BUILD" \
  --output "$PWD/build/interaction-evidence/16/final/channel" "$KOHMAR_UI_EVIDENCE"/all-live/*
python3 tools/codec_channel.py --verify --output "$PWD/build/interaction-evidence/16/final/channel"
```

Парные серии готовых байтов и кодирования во время работы проходят по одному
типу локального канала в двух направлениях. `report.json` хранит результаты
по формату, направлению и повтору. Первичные интервалы доступны в `run-*`.

Понадобятся [сборки и тестовое окружение T01](#опрос-t01). Сборка кодеков
включается отдельно. При включённом профиле укажите каталог заголовков RapidJSON
в RAPIDJSON_INCLUDE_DIR. Для Fedora 45 можно извлечь заголовки из подписанного
rapidjson-devel в локальный каталог сборки. Остальные программы системы
пакет не используют.

```sh
mkdir -p build/interaction-sdk/packages
(cd build/interaction-sdk/packages && dnf5 download rapidjson-devel.x86_64)
(cd build/interaction-sdk && rpmkeys --checksig packages/rapidjson-devel-*.rpm && \
  rpm2cpio packages/rapidjson-devel-*.rpm | cpio -id './usr/include/rapidjson/*' './usr/share/licenses/*')
cmake -S ADS -B build/interaction-release -DBUILD_TESTING=ON -DKOHMAR_BUILD_EVAL=ON \
  -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DRAPIDJSON_INCLUDE_DIR="$PWD/build/interaction-sdk/usr/include"
cmake --build build/interaction-release
export KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/interaction-release"
export KOHMAR_TEST_CODECS=1
export KOHMAR_UI_EVIDENCE="$PWD/build/interaction-evidence/08/codecs"
export KOHMAR_CODEC_EVIDENCE="$PWD/build/interaction-evidence/08/agents"
(cd web/server && ./gradlew --no-daemon agentJar)
(cd web/server && ./gradlew --no-daemon check bootJar --max-workers=2)
ctest --test-dir build/interaction-release -R '^test_benchmark_codec_json$' --no-tests=error --output-on-failure
npm --prefix web/frontend ci
npm --prefix web/frontend run build
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'K01 codec')
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'K01 measured corpus')
python3 tools/check_codecs.py "$KOHMAR_UI_EVIDENCE/K01" "$KOHMAR_UI_EVIDENCE"/corpus/K01/*
```

[Измерительный профиль](../contracts/benchmark/v1/codec/README.md) фиксирует
границы фаз. В «Эксперименты» → «Java и C++» выберите «Сериализация».
Проверка из Chrome сохраняет выбранную попытку, отчёт, файлы обоих языков,
сведения о повторном запуске и отмене. Отдельная серия через API сохраняет
пять размеров байтовых данных, шесть структур и пустое тело. Для данных
другой сборки выберите отдельный каталог KOHMAR_UI_EVIDENCE.

### Дополнительная сборка K02

Для второго кодека нужны заголовки RapidJSON из предыдущего примера и пакет
компилятора схем с библиотеками той же версии. Для воспроизведения на Fedora 45
подходит локальный SDK. Репозиторий fedora содержит protobuf 33.5-7.fc45
и abseil-cpp 20260526.0-3.fc45. Пакеты lite и testing нужны для импортированных
целей CMake. Не смешивайте версии из нескольких репозиториев.

```sh
(cd build/interaction-sdk/packages && dnf5 --repo=fedora download \
  protobuf-devel.x86_64 protobuf-compiler.x86_64 protobuf-cpp.x86_64 protobuf-java.noarch \
  protobuf-lite.x86_64 abseil-cpp.x86_64 abseil-cpp-devel.x86_64 abseil-cpp-testing.x86_64)
(
  set -eo pipefail
  cd build/interaction-sdk
  for f in packages/abseil-cpp-*.rpm packages/protobuf-*.rpm; do
    rpmkeys --checksig "$f"
    rpm2cpio "$f" | cpio -id --quiet './usr/include/*' './usr/lib64/*' \
      './usr/share/licenses/*' './usr/bin/protoc*' './usr/share/java/*'
  done
  sha256sum packages/*.rpm
)
export KOHMAR_PROTOBUF_SDK="$PWD/build/interaction-sdk/usr"
export KOHMAR_TEST_PROTOBUF=1 KOHMAR_TEST_CODECS=1
export KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/interaction-release"
export KOHMAR_UI_EVIDENCE="$PWD/build/interaction-evidence/08/with-protobuf"
export KOHMAR_CODEC_EVIDENCE="$PWD/build/interaction-evidence/08/with-protobuf-agents"
"$KOHMAR_PROTOBUF_SDK/bin/protoc" --version
cmake -S ADS -B build/interaction-release -DBUILD_TESTING=ON -DKOHMAR_BUILD_EVAL=ON \
  -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON -DKOHMAR_BUILD_PROTOBUF=ON \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
  -DRAPIDJSON_INCLUDE_DIR="$KOHMAR_PROTOBUF_SDK/include" \
  -DProtobuf_DIR="$KOHMAR_PROTOBUF_SDK/lib64/cmake/protobuf" \
  -Dabsl_DIR="$KOHMAR_PROTOBUF_SDK/lib64/cmake/absl" \
  -Dutf8_range_DIR="$KOHMAR_PROTOBUF_SDK/lib64/cmake/utf8_range"
cmake --build build/interaction-release --target benchmark_codec_pb
cmake --build build/interaction-release
(cd web/server && ./gradlew --no-daemon generateAgentProto agentJar)
(cd web/server && ./gradlew --no-daemon check bootJar --max-workers=2)
ctest --test-dir build/interaction-release -R '^test_benchmark_codec_(json|protobuf)$' --no-tests=error --output-on-failure
npm --prefix web/frontend ci
npm --prefix web/frontend run build
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'study entry|K01 codec|K02 codec|measured corpus|paired formats')
python3 tools/check_codecs.py "$KOHMAR_UI_EVIDENCE/K01" "$KOHMAR_UI_EVIDENCE"/corpus/K01/*
python3 tools/check_codecs.py "$KOHMAR_UI_EVIDENCE/K02" "$KOHMAR_UI_EVIDENCE"/corpus/K02/*
python3 tools/check_codecs.py --paired "$KOHMAR_UI_EVIDENCE"/paired/*
```

Используйте новые каталоги доказательств для каждого запуска. В
`KOHMAR_CODEC_EVIDENCE` сохраняются эталоны, оба направления восстановления,
причины отказов и результаты повторов после остановки агентов.
В `KOHMAR_UI_EVIDENCE` сохраняются скачанные попытки, снимки экрана и журнал
запросов. Парный сценарий выполняет два повтора, проверяет частичный результат
и сопоставляет 16 пар значений по языку, операции и повтору.
Для ручной загрузки восстановите имена `cpp/…` и `java/…` по подписям кнопок.
В браузере разделитель каталога в имени скачанного файла заменяется дефисом.

CMake вызывает protoc с --cpp_out для messages.pb.cc и messages.pb.h, Gradle
с --java_out для Messages.java. Обе команды читают contracts/benchmark/v1/codec/messages.proto.
Переменная KOHMAR_PROTOBUF_SDK задаёт каталог с bin/protoc и
share/java/protobuf/protobuf-java.jar. При её отсутствии agentJar собирается
без K02. Для отключения исследовательских целей используйте отдельное дерево
сборки с KOHMAR_BUILD_PROTOBUF, KOHMAR_BUILD_CODECS и KOHMAR_BUILD_BENCHMARK
в состоянии OFF.

### Перекрёстные эталоны кодеков

После сборки K01 и K02 запустите оба набора CTest. В свежем каталоге `cross`
для каждого эталона сохраняются исходный объект, файлы обоих писателей,
результаты перекрёстного чтения и контрольные суммы. В `recovery` сохраняются
результат аварийного завершения каждого агента и успешный прогон после очистки.

```sh
mkdir -p build/interaction-evidence/08
codec_evidence=$(mktemp -d "$PWD/build/interaction-evidence/08/codec-contract.XXXXXX")
KOHMAR_CODEC_EVIDENCE="$codec_evidence" ctest --test-dir build/interaction-release \
  -R '^test_benchmark_codec_(json|protobuf)$' --no-tests=error --output-on-failure
(cd web/server && ./gradlew --no-daemon test \
  --tests 'org.kohmar.web.experiment.infrastructure.process.InstalledCodecsTest')
```

Для проверки отсутствующей библиотеки Java оставьте включёнными переменные
`KOHMAR_PROTOBUF_SDK`, `KOHMAR_TEST_PROTOBUF` и `KOHMAR_TEST_INTERACTION_BUILD`
из примера K02. Тест убирает `protobuf-java.jar` из временной копии установки,
проверяет доступность K01, затем возвращает библиотеку и проверяет K02.

## Сетевые проверки агентов

Для T01 нужны Linux, Python 3.12+, OpenSSL, Qt Network с модулем OpenSSL, C++23
и JDK 25. Используются [локальные агенты](#локальные-агенты) и отдельный JAR.
В проверенном профиле Qt 6.8.2 (LGPL-3.0), OpenSSL 3 (Apache-2.0), Jackson 3.1.8
(Apache-2.0), сервер HTTPS из модуля jdk.httpserver. Проверяйте условия лицензии
своей поставки JDK. Новых SDK для T01 нет. Из корня репозитория выполните

```sh
export KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/interaction-release"
b="$KOHMAR_TEST_INTERACTION_BUILD"
jar="$PWD/web/server/build/libs/benchmark-agent.jar"
mkdir -p build/interaction-evidence/09
run=$(mktemp -d "$PWD/build/interaction-evidence/09/transport.XXXXXX")
export KOHMAR_TRANSPORT_EVIDENCE="$run/transport" KOHMAR_T01_EVIDENCE="$run/t01"
cmake -S ADS -B "$b" -G Ninja -DKOHMAR_BUILD_BENCHMARK=ON -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release
cmake --build "$b" --target benchmark_agent test_benchmark_contract
(cd web/server && ./gradlew --no-daemon agentJar bootJar)
ctest --test-dir "$b" -R '^test_benchmark_(contract|t01|transport)$' --no-tests=error --output-on-failure
```

Два узла устанавливает владелец одноразового стенда с Docker. Нужны привязки каталогов
с тем же UID, поддержка Unix-сокетов и отдельная внутренняя сеть. На стенде допускается
одна пара контейнеров kohmar-java и kohmar-cpp. После пересборки обновите оба узла.
Веб-процессу нужны права на два частных сокета. Доступ к Docker ему не требуется.
Для установленного Qt путь к модулю можно получить из qtpaths6. В собственной сборке
укажите абсолютный путь к соответствующему libqopensslbackend.so.

```sh
plugin="$(qtpaths6 --plugin-dir)/tls/libqopensslbackend.so"
python3 tools/interaction_nodes.py start --build "$b" --plugin "$plugin"
python3 -B tools/interaction_job.py "$b" probe
python3 -B tests/test_transport_agents.py --cpp "$b/benchmark_agent" --jar "$jar" \
  --placement two_hosts --evidence "$run/nodes" Transport.test_delivery \
  Transport.test_one_effect_after_lost_reply Transport.test_data_stop_keeps_control
export KOHMAR_TEST_NODES=1 KOHMAR_UI_EVIDENCE="$run/browser"
(cd web/frontend && npm ci && npm run build && npm test -- interaction-study.spec.ts -g 'transport commands')
python3 tools/check_transport.py "$run/browser/T01-same_host" "$run/browser/T01-two_hosts"
python3 tools/interaction_nodes.py stop
```

Узлы разделяют физическую машину. В каждом изолированы пространство сети, PID,
каталог временных файлов и ключи. Для управления используется отдельный Unix-сокет
с проверкой UID обоими участниками. Исполнитель принимает только свою роль, одно
задание за раз, сверяет версию, артефакт, назначение, ID, поколение и хеш плана.
Измеряемый трафик идёт через внутреннюю сеть с проверкой адреса сервера по SAN.
Лимиты внутри узла включают два разрешённых CPU, 64 дескриптора, срок жизни агента,
tmpfs 256 МиБ, контроль числа процессов и RSS группы каждые 100 мс. Дополнительно
запрашиваются лимиты Docker. В rootless Docker без делегирования cgroup они могут
не применяться. Проверяйте фактические значения перед сравнением. При недоказанной
очистке маркер аренды остаётся на диске. Перед повторной выдачей проверьте завершение
агентов и принадлежность попытки. Не удаляйте каталог другой попытки.

В тестах отказов ожидаются HTTP 400 для повреждённого тела и версии, 409 для конфликта
ID, 413 для превышения 1 МиБ, 415 для неверного типа. Ошибки доверия и идентичности
дают ноль доставок. Контрольные обрывы перед обработкой и после неё оставляют
первичные данные с повторными передачами. Эти попытки исключены из чистого сравнения.
Для независимого расчёта передайте каталоги успешно завершённых попыток программе
`tools/check_transport.py`. Она проверяет оба индекса и сравнивает отчёты до округления.

### T02 и парное сравнение с T01

Используйте [SDK для K02](#дополнительная-сборка-k02). В дополнение к
`messages.proto` генераторы protoc 33.5 обрабатывают
[transport.proto](../contracts/benchmark/v1/codec/transport.proto). Нативный агент
`benchmark_agent_pb` использует libprotobuf 6.33.5, агент JVM — protobuf-java 4.33.5
(BSD-3-Clause). Соберите цели перед запуском узлов. Переменные `b`, `run` и `jar`
задайте по [инструкции T01](#сетевые-проверки-агентов).

```sh
cmake -S ADS -B "$b" -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON -DKOHMAR_BUILD_PROTOBUF=ON
cmake --build "$b" --target benchmark_agent benchmark_agent_pb benchmark_codec benchmark_codec_pb
(cd web/server && ./gradlew --no-daemon generateAgentProto agentJar check bootJar)
"$b/benchmark_agent_pb" probe T02
java -jar "$jar" probe T02
ctest --test-dir "$b" -R '^test_benchmark_transport_protobuf$' --no-tests=error --output-on-failure
python3 tools/compare_poll.py --build "$b" --output "$run/pairs"
python3 tools/check_transport.py --format-pairs "$run"/pairs/*/
```

После запуска узлов с этими сборками выполните

```sh
python3 tools/interaction_job.py "$b" probe-pb
python3 -B tests/test_transport_agents.py --cpp "$b/benchmark_agent_pb" --jar "$jar" \
  --adapter T02 --placement two_hosts --evidence "$run/nodes-t02" Transport.test_delivery \
  Transport.test_one_effect_after_lost_reply Transport.test_data_stop_keeps_control
export KOHMAR_TEST_PROTOBUF=1 KOHMAR_TEST_NODES=1 KOHMAR_UI_EVIDENCE="$run/ui-t02"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T02 transport commands')
python3 tools/check_transport.py "$run/ui-t02/T02-same_host" "$run/ui-t02/T02-two_hosts"
```

T02 использует POST /benchmark/v1/protobuf, application/x-protobuf и одно соединение
HTTP/1.1 с mTLS. Роли, ресурсные пределы, очередь и граница подтверждения совпадают
с T01 controlled. Повреждение длины, усечение и неизвестная версия дают HTTP 400,
превышение 1 МиБ — 413, другой тип тела — 415. Серии сравниваются при периоде 500 мс.
В отчёте разность вычисляется как T02 минус T01, отношение — T02 к T01. Объём HTTP
включает заголовки и тела в обоих направлениях до шифрования. Двух повторов достаточно
для проверки группировки. Для эксплуатационных выводов нужна отдельная серия.

Для проверки 09.4 запустить из корня с новым каталогом доказательств.

```sh
for adapter in T01 T02; do
  python3 tests/test_transport_agents.py --adapter "$adapter" \
    --cpp build/interaction-release/benchmark_agent --jar web/server/build/libs/benchmark-agent.jar \
    --evidence "$run/options-$adapter" Transport.test_controls_have_unique_verified_variant_ids
done
```

Контроль использует один и тот же вход, интервал 100 мс и четыре разных `variant_id`.
После базовой попытки отдельно ограничиваются версии TLS до 1.2, чередуются два
соединения с одним активным запросом и включается Deflate только для тел запросов.
Проверяются согласованная версия, порты и фактические длины с обеих сторон.
Сжатие может увеличить короткий пустой запрос. Для `poll-v1` эти настройки
недопустимы. В обоих профилях после конца подачи при отсутствии незавершённых
операций агент ожидает конец интервала без новых пустых опросов.

### T03 и постоянный канал WSS

Собрать `benchmark_agent` и `agentJar` по инструкциям для T01. Отдельный сетевой SDK
не требуется. Используются QSslSocket из Qt Network и SSLServerSocket из JDK.
На двух узлах заново развернуть собранные файлы по разделу сетевых проверок.
Профиль controlled задаёт один канал mTLS без сжатия, одно сообщение в работе,
один объект до 1 МиБ, очередь из 512 элементов и подтверждение обработчика.
Сервер принимает обновление HTTP/1.1 до WebSocket 13 только на `/benchmark/v1/stream`.
Клиент проверяет ответ 101 и Sec-WebSocket-Accept, передаёт маскированные кадры.
Расширения WebSocket и внешние серверы в этом тестовом профиле не используются.

Начальная служебная посылка устанавливает сеанс. Для команд Java ожидает пробуждения
от генератора, передаёт команду и получает результат через тот же канал. План не
задаёт период опроса. Для телеметрии C++ отправляет одно событие за раз. При потере
ответа ожидает 100 мс, затем открывает новый сеанс с тем же логическим ID. В журналах
`polls.jsonl` и `handler.jsonl` хранятся пары сообщений, тип и размеры кадров до TLS.
Управляющие кадры не считаются прикладными подтверждениями. Время в разных процессах
не вычитается. Часы RTT принадлежат инициатору операции.

Из корня с новым каталогом `run` и работающими узлами выполнить

```sh
export KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/interaction-release"
export KOHMAR_TRANSPORT_EVIDENCE="$run/stream"
ctest --test-dir "$KOHMAR_TEST_INTERACTION_BUILD" -R '^test_benchmark_wss$' --no-tests=error --output-on-failure
python3 tests/test_transport_agents.py --adapter T03 --placement two_hosts \
  --cpp "$KOHMAR_TEST_INTERACTION_BUILD/benchmark_agent" --jar web/server/build/libs/benchmark-agent.jar \
  --evidence "$run/stream-nodes" Transport.test_delivery Transport.test_one_effect_after_lost_reply \
  Transport.test_data_stop_keeps_control
export KOHMAR_TEST_NODES=1 KOHMAR_UI_EVIDENCE="$run/wss-ui"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T03 transport commands')
python3 tools/check_transport.py "$run/wss-ui/T03-same_host" "$run/wss-ui/T03-two_hosts"
```

В проверке границ отдельный клиент разделяет UTF-8 внутри символа, отправляет ping
между фрагментами и прерывает незавершённое сообщение. Неверный тип, версия, усечение
и превышение лимита завершают сеанс без прикладного ответа. Исправный обмен в новом
сеансе обязателен. Полный код штатного завершения — 1000.

### T04 и сравнение форматов WSS

Зависимости и команды генерации те же, что для T02. Маршрут и лимиты WSS совпадают
с T03. В T04 первый кадр имеет тип 2, продолжения — 0. Типы `Request` и `Reply`
из `transport.proto` передаются напрямую. Неверный тип, версия или неполный объект
закрывают текущий сеанс. Отдельно проверяются подтверждение предыдущего сообщения,
отказ при повреждённой длине и новый сеанс со следующим корректным сообщением.
Перед запуском собрать обе цели агентов и перезапустить оба узла.

```sh
export KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/interaction-release"
export KOHMAR_TRANSPORT_EVIDENCE="$run/stream-pb"
ctest --test-dir "$KOHMAR_TEST_INTERACTION_BUILD" -R '^test_benchmark_wss_protobuf$' --no-tests=error --output-on-failure
python3 tests/test_transport_agents.py --adapter T04 --placement two_hosts \
  --cpp "$KOHMAR_TEST_INTERACTION_BUILD/benchmark_agent" --jar web/server/build/libs/benchmark-agent.jar \
  --evidence "$run/stream-pb-nodes" Transport.test_delivery Transport.test_one_effect_after_lost_reply \
  Transport.test_data_stop_keeps_control
export KOHMAR_TEST_NODES=1 KOHMAR_TEST_PROTOBUF=1 KOHMAR_UI_EVIDENCE="$run/wss-pb-ui"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T04 transport commands|WSS format pair')
python3 tools/check_transport.py "$run/wss-pb-ui/T04-same_host" "$run/wss-pb-ui/T04-two_hosts"
python3 tools/compare_poll.py --build "$KOHMAR_TEST_INTERACTION_BUILD" --protocol wss --output "$run/pair-wss"
python3 tools/check_transport.py --format-pairs "$run"/pair-wss/*/
```

Команда сравнения проверяет два повтора для каждого направления. Не изменять исходники
или стенд во время серии. Для WSS `body_bytes` учитывает содержимое сообщений,
`frame_bytes` дополнительно учитывает заголовки и маскирование кадров данных.
Рукопожатие, кадры управления и TLS не входят в эти числа. В отчёте сравнения
разность вычисляется как T04 минус T03, отношение — T04 к T03.

Для проверки потери координатора с поднятыми узлами выполнить

```sh
python3 tests/test_transport_agents.py --adapter T04 --placement two_hosts \
  --cpp "$KOHMAR_TEST_INTERACTION_BUILD/benchmark_agent" --jar web/server/build/libs/benchmark-agent.jar \
  --evidence "$run/reconcile" Transport.test_coordinator_loss_is_quarantined_until_proven_stopped
```

При обрыве управления исполнитель останавливает дочерний процесс и очищает временные
файлы. Пока не проверены ID попытки, поколение, хеш плана и квитанция того же узла,
повторная выдача заблокирована. Сверка освобождает ресурс и сохраняет исходную ошибку.
Счётчик `queue_peak` показывает максимум принятых элементов в очереди до подтверждения.
В `java/index.json` сохраняются доступные счётчики выделенных байтов и суммарного
времени сборок мусора за время жизни сервера. Это данные JVM за серию, включая
прогрев. Для C++ сохраняются наблюдаемые CPU и RSS, счётчика аллокаций нет.

### T05 и сравнение трёх транспортов

[Сервис Exchange](../contracts/benchmark/v1/codec/service.proto) использует типы
`Request` и `Reply` T02 и T04. Один двунаправленный вызов
`/kohmar.transport.v1.Exchange/Transfer` работает через HTTP/2 с mTLS.
Java использует grpc-netty-shaded и TLS из JDK, требует клиентский сертификат,
разрешает один одновременный вызов на соединение и задаёт окно 65 535 байт.
Автоматический запрос сообщений отключён. Сервер запрашивает по одному сообщению
после обработки предыдущего. Предел сообщения 1 МиБ, сжатие выключено.
C++ отключает прокси и повторы gRPC, проверяет адрес и аутентификацию.
Клиент видит адрес сервера через `peer()`. Шифр, версию TLS и порт клиента
он получает из начальных метаданных сервера. Это одно наблюдение JSSE.

Для Linux x86-64 с Qt 6, JDK 25, RapidJSON 1.1, Ninja, Docker и Chromium
установите gRPC C++ и Java 1.78.0 (Apache-2.0) вместе с Protobuf 33.5.
Ниже приведён вариант с micromamba. Сборки Abseil и RE2 должны быть совместимы
с libgrpc. Утилита grpcio нужна только для независимой проверки границ.
Gradle получает зависимости Java по BOM gRPC и генерирует сервис вместе с типами.
Для базовой сборки без SDK снимите обе переменные SDK и используйте отдельные
каталоги сборки. T01 и T03 должны оставаться доступными.

```sh
mkdir -p build/interaction-evidence/09
run=$(mktemp -d "$PWD/build/interaction-evidence/09/complete.XXXXXX")
sdk="$PWD/build/interaction-sdk-grpc"
micromamba create -y -p "$sdk" -c conda-forge --override-channels \
  libprotobuf=6.33.5=h2b00c02_0 libabseil=20260107.0=cxx17_h7b12aa8_0 \
  libgrpc=1.78.0=h1d1128b_1 c-ares=1.34.6 libre2-11=2025.11.05=h0dc7533_1 re2=2025.11.05=h5301d42_1
mkdir -p "$sdk/share/java/protobuf"
maven=https://repo.maven.apache.org/maven2
curl -fLsS "$maven/com/google/protobuf/protobuf-java/4.33.5/protobuf-java-4.33.5.jar" \
  -o "$sdk/share/java/protobuf/protobuf-java.jar"
curl -fLsS "$maven/io/grpc/protoc-gen-grpc-java/1.78.0/protoc-gen-grpc-java-1.78.0-linux-x86_64.exe" \
  -o "$sdk/protoc-gen-grpc-java"
(cd "$sdk" && sha256sum -c - <<'SUMS'
cb9e00d6e3d4b1305f3fdc147490ce347bfe8c05dc821a433b23b2ff28749bb1  share/java/protobuf/protobuf-java.jar
c02dd4d757b6794072a1675c2a9f232631b64c3d53c1ec19effb0504859a82ff  protoc-gen-grpc-java
SUMS
)
chmod +x "$sdk/protoc-gen-grpc-java"
python3 -m venv "$run/../venv-grpc"
. "$run/../venv-grpc/bin/activate"
python3 -m pip install grpcio==1.78.0
export KOHMAR_PROTOBUF_SDK="$sdk" KOHMAR_GRPC_SDK="$sdk"
export KOHMAR_TEST_CODECS=1 KOHMAR_TEST_PROTOBUF=1 KOHMAR_TEST_GRPC=1
b="$PWD/build/interaction-release"
jar="$PWD/web/server/build/libs/benchmark-agent.jar"
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_TEST_ADS_EVAL="$b/ads_eval"
export KOHMAR_TEST_DEVICE_LINK="$b/tests/test_device_link"
export KOHMAR_T01_EVIDENCE="$run/t01" KOHMAR_CODEC_EVIDENCE="$run/codecs"
export KOHMAR_TRANSPORT_EVIDENCE="$run/transport"
cmake -S ADS -B "$b" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="$sdk" \
  -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON -DKOHMAR_BUILD_PROTOBUF=ON \
  -DKOHMAR_BUILD_GRPC=ON -DBUILD_TESTING=ON -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build "$b"
(cd web/server && ./gradlew --no-daemon generateAgentProto agentJar check bootJar)
ctest --test-dir "$b" -N
ctest --test-dir "$b" --no-tests=error --output-on-failure
python3 tools/check_cxx_standard.py --compile-commands "$b/compile_commands.json"
python3 tools/check_interaction.py contracts/benchmark/v1/metrics
```

В полном CTest тест `test_benchmark_grpc` проверяет в том числе отсутствие
сертификата, превышение лимита, повреждённое сообщение, неизвестную версию,
два ответа после полузакрытия, истечение срока, повтор и перегрузку.
Для отдельного прогона укажите новый каталог `KOHMAR_TRANSPORT_EVIDENCE`
и фильтр `-R '^test_benchmark_grpc$'`. При разрыве смотрите `rpc_status`,
`session`, `confirmed_before` и `pending_id`. Повтор приложения в новом потоке
сохраняет логический ID. Закрытие записи и успешный статус вызова сами по себе
не подтверждают доставку. В длине кадра gRPC учтено пять байтов префикса
на сообщение. Заголовки HTTP/2, управляющие кадры и TLS исключены.

Поднимите два узла на одноразовом стенде из раздела
[сетевых проверок](#сетевые-проверки-агентов). Для полной серии браузера
также нужны зависимости и переменные из раздела проверок веб-интерфейса.
Запускайте проверки последовательно, без параллельной сборки на тех же ядрах.

```sh
plugin="$(qtpaths6 --plugin-dir)/tls/libqopensslbackend.so"
python3 tools/interaction_nodes.py start --build "$b" --plugin "$plugin"
trap 'python3 tools/interaction_nodes.py stop' EXIT
python3 tools/interaction_job.py "$b" probe-grpc
python3 tests/test_transport_agents.py --adapter T05 --placement two_hosts \
  --cpp "$b/benchmark_agent" --jar "$jar" --evidence "$run/nodes-t05" \
  Transport.test_delivery Transport.test_one_effect_after_lost_reply \
  Transport.test_data_stop_keeps_control Transport.test_coordinator_loss_is_quarantined_until_proven_stopped
export KOHMAR_TEST_NODES=1 KOHMAR_UI_EVIDENCE="$run/ui"
(cd web/frontend && npm ci && npm run build && npm test)
python3 tools/check_transport.py "$run"/ui/T0?-*/ "$run"/ui/matrix/*/
python3 tools/interaction_nodes.py stop
trap - EXIT
for protocol in https wss transports; do
  python3 tools/compare_poll.py --build "$b" --protocol "$protocol" --output "$run/$protocol"
  mode=--format-pairs
  if [ "$protocol" = transports ]; then mode=--transports; fi
  python3 tools/check_transport.py "$mode" "$run/$protocol"/*/ > "$run/$protocol-independent.json"
done
```

Сохраните `order.json` до начала анализа. В каждом направлении выполняются
два повтора с обратным порядком адаптеров. Для телеметрии подаётся 100 событий
по 256 байт за 10 с, для короткой проверки сравнения — 4 команды за 4 с.
Отдельные проверки доставки используют 100 команд. В контроле T02 опрашивает
каждые 500 мс, T04 и T05 используют поток с одним событием в сообщении.
Отношения и разности считаются внутри каждой тройки относительно T02.
Серии из разных размещений и уровней подтверждения не объединяются.

| Адаптер | Клиент C++ | Сервер Java | Формат и наблюдаемая граница |
| --- | --- | --- | --- |
| T01 | Qt Network 6.8.2, OpenSSL | JDK 25, JSSE, Jackson 3.1.8 | JSON, тело POST и размер HTTP/1.1 |
| T02 | Qt Network, libprotobuf 6.33.5 | JSSE, protobuf-java 4.33.5 | Protobuf, та же граница HTTP/1.1 |
| T03 | QSslSocket | JSSE, Jackson | JSON, текстовое сообщение WSS и кадры |
| T04 | QSslSocket, libprotobuf | JSSE, protobuf-java | Protobuf, бинарное сообщение WSS и кадры |
| T05 | gRPC C++ 1.78.0, libprotobuf | gRPC Java 1.78.0, Netty, JSSE, protobuf-java | Protobuf, сообщение gRPC с префиксом |

Во всех пяти случаях подтверждение формирует обработчик. Для теста исчезновения
зависимости Playwright создаёт отдельную папку с копиями агентов, поочерёдно
убирает каждый необходимый клиент после проверки плана и обращается к API старта.
Ожидаются HTTP 503 и сохранение черновика. Если исчез только клиент gRPC, в форме
должен остаться доступным T04. Фильтр для отдельного запуска —
`npm test -- interaction-study.spec.ts -g 'transport start rechecks'` из `web/frontend`.

### T06 и локальный UDS

Используйте [сборку K02](#дополнительная-сборка-k02) с обоими агентами и Java 25.
На Linux тест `test_benchmark_uds` регистрируется при
`KOHMAR_BUILD_BENCHMARK=ON` и `KOHMAR_BUILD_PROTOBUF=ON`. Тест сверяет 100 событий
и 100 команд, проверяет границы фрейма и отмену, повторяет запуск с новым поколением
и проверяет отказ независимого пересчёта после подмены строк с обновлённым хешем.
Отдельные случаи подтверждают сохранение занятого пути и повтор того же ID
при потере ответа до и после обработки.

```sh
b="$PWD/build/interaction-release"
mkdir -p build/interaction-evidence/10
run=$(mktemp -d "$PWD/build/interaction-evidence/10/uds.XXXXXX")
export KOHMAR_UDS_EVIDENCE="$run/agents"
ctest --test-dir "$b" -R '^test_benchmark_uds$' --no-tests=error --output-on-failure
python3 tools/compare_poll.py --build "$b" --protocol local-ipc --output "$run/control"
python3 tools/check_transport.py --local-ipc "$run"/control/*/
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_TEST_UDS=1 KOHMAR_UI_EVIDENCE="$run/browser"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T06 transport commands')
python3 tools/check_transport.py "$run/browser/T06-same_host"
```

Каждый прогон использует собственные процессы, рабочий каталог и сокет. После
остановки проверяются поле `clean` и отсутствие каталога `work`. Playwright
останавливает временную PostgreSQL. Каталог `run` содержит первичные материалы
проверки и может быть удалён после архивации.

### T12 и сравнение форматов UDS

На Linux базовая цель `benchmark_agent` и `agentJar` с JDK 25 включают T12
без дополнительных библиотек формата. Тест `test_benchmark_uds_json`
проверяет 100 событий и 100 команд, фрагментированный префикс, два кадра
в одной записи, точный предел тела, неверную версию, дубли полей и
повреждённый UTF-8. После отклонения проверяется новое подключение.
Варианты T06 и T12 совместно проверяются после [сборки K02](#дополнительная-сборка-k02).

```sh
b="$PWD/build/interaction-release"
mkdir -p build/interaction-evidence/17
run=$(mktemp -d "$PWD/build/interaction-evidence/17/uds-json.XXXXXX")
export KOHMAR_UDS_EVIDENCE="$run/agents"
ctest --test-dir "$b" -R '^test_benchmark_uds_json$' --no-tests=error --output-on-failure
python3 tools/compare_poll.py --build "$b" --protocol uds-formats --output "$run/control"
python3 tools/check_transport.py --uds-formats "$run"/control/*/
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_TEST_PROTOBUF=1 KOHMAR_TEST_UDS=1
export KOHMAR_TEST_UDS_JSON=1 KOHMAR_UI_EVIDENCE="$run/browser"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T12 transport commands|UDS format pair')
python3 tools/check_transport.py "$run/browser/T12-same_host"
python3 tools/check_study_archive.py "$run/browser/T12-study.zip"
```

### T13 и сравнение путей gRPC

T13 использует общую сборку gRPC 1.78.0 на Linux. Требуются JDK 25,
поставляемый в `grpc-netty-shaded` драйвер epoll и `grpcio` для независимой
проверки границ и клиентской аутентификации. При отсутствии gRPC или epoll
профиль недоступен. Интеграционный тест сопоставляет дескрипторы обоих
процессов из `/proc/<pid>/fd` с таблицами Unix, TCP и TCP6. Проверяются
занятый или пропавший сокет, следующий запуск и взаимная аутентификация.

```sh
b="$PWD/build/interaction-release"
mkdir -p build/interaction-evidence/17
run=$(mktemp -d "$PWD/build/interaction-evidence/17/grpc-uds.XXXXXX")
export KOHMAR_TRANSPORT_EVIDENCE="$run/agents"
ctest --test-dir "$b" -R '^test_benchmark_grpc(_uds)?$' --no-tests=error --output-on-failure
python3 tools/compare_poll.py --build "$b" --protocol grpc-paths --output "$run/control"
python3 tools/check_transport.py --grpc-paths "$run"/control/*/
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_TEST_PROTOBUF=1 KOHMAR_TEST_GRPC=1
export KOHMAR_TEST_GRPC_UDS=1 KOHMAR_UI_EVIDENCE="$run/browser"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T13 transport commands|T13 coordinator interruption|gRPC path pair')
python3 tools/check_transport.py "$run/browser/T13-same_host"
python3 tools/check_study_archive.py "$run/browser/T13-study.zip"
```

### T14 и длительный опрос HTTPS

Нужны базовые `benchmark_agent` и `agentJar`, JDK 25 и TLS Qt. Дополнительный
SDK отсутствует. `test_benchmark_long_poll` проверяет 100 сообщений в каждом
направлении, предел ожидания 750 мс, немедленный ответ на готовую команду,
разрыв ожидающего запроса, повтор идентификатора с одним эффектом и очистку.
В S08 сетевое воздействие запускают только внутри выделенного стенда.

```sh
b="$PWD/build/interaction-release"
mkdir -p build/interaction-evidence/17
run=$(mktemp -d "$PWD/build/interaction-evidence/17/long-poll.XXXXXX")
export KOHMAR_TRANSPORT_EVIDENCE="$run/agents"
ctest --test-dir "$b" -R '^test_benchmark_(long_poll|transport)$' --no-tests=error --output-on-failure
python3 tools/compare_poll.py --build "$b" --protocol long-poll --output "$run/control"
python3 tools/check_transport.py --long-poll "$run"/control/*/
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_TEST_LONG_POLL=1 KOHMAR_UI_EVIDENCE="$run/browser"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T14 transport commands|T14 coordinator interruption|Long polling request pair')
python3 tools/check_transport.py "$run/browser/T14-same_host"
python3 tools/check_study_archive.py "$run/browser/T14-study.zip"
```

### T07 и очереди mmap

В Linux x86-64 на glibc включите дополнительные цели [сборки K02](#дополнительная-сборка-k02).
CMake добавит `libbenchmark_ipc_ring.so`. Сборка JAR требует JDK 25. Нативный
тест проверяет два поколения, заполнение, тайм-аут и двусторонний порядок
через несколько оборотов. Отдельные процессы останавливаются до публикации
слота и при заполненной очереди с ожидающим производителем. Интеграционный
тест сверяет 100 сообщений каждого направления, отмену и независимый пересчёт. Отдельное поколение хранится
в собственном файле, который исчезает после остановки процессов.

```sh
b="$PWD/build/interaction-release"
mkdir -p build/interaction-evidence/10
run=$(mktemp -d "$PWD/build/interaction-evidence/10/mmap.XXXXXX")
export KOHMAR_UDS_EVIDENCE="$run/agents"
ctest --test-dir "$b" -R '^test_benchmark_(ipc_ring|mmap)$' --no-tests=error --output-on-failure
python3 tools/compare_poll.py --build "$b" --protocol ipc-with-ring --output "$run/control"
python3 tools/check_transport.py --local-ipc "$run"/control/*/
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_TEST_MMAP=1 KOHMAR_UI_EVIDENCE="$run/browser"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T07 transport commands')
python3 tools/check_transport.py "$run/browser/T07-same_host"
```

### T08 и JNI

Укажите JDK 25 через `JAVA_HOME` и `PATH`. К конфигурации с агентами
добавьте `-DKOHMAR_BUILD_NATIVE=ON -DBUILD_TESTING=ON`. Вместе с библиотекой
будут собраны отдельно загружаемые тестовые фикстуры несовместимого ABI и
аварийного завершения. У рабочего профиля есть только основной путь библиотеки.

```sh
b="$PWD/build/interaction-release"
cmake --build "$b" --target benchmark_agent benchmark_native benchmark_native_wrong_abi benchmark_native_crash_fixture
export KOHMAR_TEST_NATIVE=1 KOHMAR_TEST_INTERACTION_BUILD="$b"
(cd web/server && ./gradlew --no-daemon agentJar check bootJar)
mkdir -p build/interaction-evidence/10
run=$(mktemp -d "$PWD/build/interaction-evidence/10/jni.XXXXXX")
export KOHMAR_NATIVE_EVIDENCE="$run/agents"
ctest --test-dir "$b" -R '^test_benchmark_native_calls$' --no-tests=error --output-on-failure
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_TEST_NATIVE=1 KOHMAR_UI_EVIDENCE="$run/browser"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T08 JNI')
python3 tools/check_native.py "$run/browser/T08"
```

Два чистых запуска сверяют 100 входов во всех режимах с `-Xcheck:jni`.
Тест проверяет типизированные ошибки ABI и короткого буфера, отдельное завершение
JVM и следующую попытку. После очистки проверяются завершение группы и отсутствие
рабочего каталога. Дампы отключены.

### T09 и FFM

Используйте ту же [сборку с нативной библиотекой](#t08-и-jni).
Проверки включают запрет доступа в JVM, закрытый сегмент, несовместимый ABI
и отдельную фикстуру, завершающую JVM. Для парного контроля выполняются
два повтора T08 и T09 с изменением порядка. Пересчёт сверяет хеши библиотеки,
JDK, входов и расписания, количество переходов, размеры пакетов и копии.

```sh
b="$PWD/build/interaction-release"
mkdir -p build/interaction-evidence/10
run=$(mktemp -d "$PWD/build/interaction-evidence/10/ffm.XXXXXX")
export KOHMAR_NATIVE_EVIDENCE="$run/agents"
ctest --test-dir "$b" -R '^test_benchmark_(native_calls|ffm_calls)$' --no-tests=error --output-on-failure
python3 tools/compare_native.py --build "$b" --output "$run/pairs"
python3 tools/check_native.py --pairs "$run"/pairs/*/
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_TEST_FFM=1 KOHMAR_UI_EVIDENCE="$run/browser"
export KOHMAR_TEST_NATIVE_ISOLATION=1 KOHMAR_TEST_NATIVE_ADSD="$b/adsd"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T09 uses only|native fixture crashes')
python3 tools/check_native.py "$run/browser/T09"
```

Для изоляции Playwright использует временную PostgreSQL, отдельный веб-процесс
и обычный `adsd` с тестовым сертификатом. Устройство отвечает через API.
При аварии одноразовой JVM проверяются другой принятый прогон, новое
исполнение через веб и тот же процесс `adsd`. После каждого сбоя тест
запускает следующую попытку с рабочей библиотекой.

### Общая браузерная проверка этапа 10

Для проверки всех вариантов соберите оба агента Protobuf и gRPC, библиотеку
для JNI и FFM, `ads_eval`, `adsd` и тестовое устройство. Запустите два
изолированных узла и сохраните список обнаруженных сценариев и полный отчёт.

```sh
b="$PWD/build/interaction-release"
mkdir -p build/interaction-evidence/10
run=$(mktemp -d "$PWD/build/interaction-evidence/10/web.XXXXXX")
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_UI_EVIDENCE="$run/downloads"
export KOHMAR_TEST_PROTOBUF=1 KOHMAR_TEST_GRPC=1 KOHMAR_TEST_CODECS=1 KOHMAR_TEST_NODES=1
export KOHMAR_TEST_UDS=1 KOHMAR_TEST_MMAP=1 KOHMAR_TEST_NATIVE=1 KOHMAR_TEST_FFM=1
export KOHMAR_TEST_NATIVE_ISOLATION=1 KOHMAR_TEST_NATIVE_ADSD="$b/adsd"
export KOHMAR_TEST_ADS_EVAL="$b/ads_eval" KOHMAR_TEST_DEVICE_LINK="$b/tests/test_device_link"
(
  set -e
  trap 'python3 tools/interaction_nodes.py stop --build "$b"' EXIT
  python3 tools/interaction_nodes.py start --build "$b"
  (
    cd web/frontend
    npm ci
    npm run build
    KOHMAR_WEB_FIXTURE_DIR="$run/list-fixture" node_modules/.bin/playwright test --list > "$run/found.log"
    PLAYWRIGHT_JSON_OUTPUT_FILE="$run/browser.json" npm test -- --reporter=line,json
  )
)
```

При отдельном повторе для матриц укажите фильтр `-g 'local comparisons'`.
После прогона временная PostgreSQL останавливается, собственный каталог
браузерной фикстуры удаляется. В `run` сохраняются снимки, разрешённые к
загрузке файлы и ответы с результатами.

### T11 и JNA

Используйте [нативную сборку](#t08-и-jni) и JDK 25. Дополнительный параметр
`-DKOHMAR_TEST_JNA=ON` регистрирует CTest для JAR, собранного с `KOHMAR_JNA=1`.
Проверка допуска нативных вызовов охватывает разрешённый запуск, несовместимый
ABI и запрет нативного доступа. При `-Xcheck:jni` встроенный загрузчик JNA
5.19.1 печатает один известный диагностический вывод при старте. В JUnit
проверяются точный текст и стек загрузчика. В измерениях всех трёх привязок
`-Xcheck:jni` выключен.

```sh
b="$PWD/build/interaction-release"
cmake -S ADS -B "$b" -DKOHMAR_TEST_JNA=ON -DKOHMAR_BUILD_NATIVE=ON -DBUILD_TESTING=ON
cmake --build "$b" --target benchmark_agent benchmark_native benchmark_native_wrong_abi benchmark_native_crash_fixture
export KOHMAR_JNA=1 KOHMAR_TEST_NATIVE=1 KOHMAR_TEST_JNA=1 KOHMAR_TEST_INTERACTION_BUILD="$b"
(cd web/server && ./gradlew --no-daemon check agentJar bootJar)
mkdir -p build/interaction-evidence/17
run=$(mktemp -d "$PWD/build/interaction-evidence/17/jna.XXXXXX")
export KOHMAR_NATIVE_EVIDENCE="$run/agents" KOHMAR_UI_EVIDENCE="$run/browser"
ctest --test-dir "$b" -R '^test_benchmark_jna_calls$' --no-tests=error --output-on-failure
python3 tools/compare_native.py --jna --build "$b" --output "$run/controls"
python3 tools/check_native.py --pairs "$run"/controls/*/
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T11 uses only|T11 rejects transport workload')
python3 tools/check_native.py "$run/browser/T11"
python3 tools/check_study_archive.py "$run/browser/T11-study.zip"
```

Проверка с `KOHMAR_TEST_JNA_DISABLED=1` запускается с базовым `agentJar`,
собранным без `KOHMAR_JNA`. Она подтверждает недоступный T11 в браузере и
отказ старта через API при доступном JNI. Возвращайте JAR с JNA перед
повторным запуском T11.

### T10 и выделенный брокер MQTT

Нужны Protobuf из [сборки K02](#дополнительная-сборка-k02), Qt 6, JDK 25,
Linux и OpenSSL. Mosquitto 2.0.21 и Eclipse Paho Java 1.2.5 распространяются
под EPL 2.0 и EDL 1.0. Цель `benchmark_agent_mqtt` включается отдельно. Приёмка
использует реальный брокер по пути `mqtt-broker` в каталоге сборки и клиенты
`mosquitto_pub` и `mosquitto_sub`. Готовность экземпляра проверяется перед
запуском агентов.

```sh
root="$PWD"
mqtt="$root/build/mqtt-sdk"
b="$root/build/interaction-release"
mkdir -p "$mqtt/source" "$mqtt/bin" "$mqtt/share/java" build/interaction-evidence/11
run=$(mktemp -d "$root/build/interaction-evidence/11/mqtt.XXXXXX")
curl -fLsS https://mosquitto.org/files/source/mosquitto-2.0.21.tar.gz -o "$mqtt/source/mosquitto-2.0.21.tar.gz"
curl -fLsS https://repo.maven.apache.org/maven2/org/eclipse/paho/org.eclipse.paho.client.mqttv3/1.2.5/org.eclipse.paho.client.mqttv3-1.2.5.jar \
  -o "$mqtt/share/java/paho-mqtt.jar"
(cd "$mqtt" && sha256sum -c - <<'SUMS'
7ad5e84caeb8d2bb6ed0c04614b2a7042def961af82d87f688ba33db857b899d  source/mosquitto-2.0.21.tar.gz
59914287adac506a28d5e8172eed262a22605f3df4d426b9d92f41dae2448185  share/java/paho-mqtt.jar
SUMS
)
tar -xzf "$mqtt/source/mosquitto-2.0.21.tar.gz" -C "$mqtt/source"
cmake -S "$mqtt/source/mosquitto-2.0.21" -B "$mqtt/broker-build" \
  -DCMAKE_BUILD_TYPE=Release -DDOCUMENTATION=OFF -DWITH_WEBSOCKETS=OFF \
  -DWITH_CJSON=OFF -DWITH_SRV=OFF -DWITH_PLUGINS=OFF -DWITH_APPS=OFF \
  -DWITH_DLT=OFF -DWITH_SYSTEMD=OFF
cmake --build "$mqtt/broker-build" --target mosquitto mosquitto_pub mosquitto_sub
cp "$mqtt/broker-build/src/mosquitto" "$mqtt/broker-build/client/mosquitto_pub" \
  "$mqtt/broker-build/client/mosquitto_sub" "$mqtt/bin/"
cmake -S ADS -B "$b" -DKOHMAR_BUILD_BENCHMARK=ON -DKOHMAR_BUILD_CODECS=ON -DKOHMAR_BUILD_PROTOBUF=ON \
  -DKOHMAR_BUILD_MQTT=ON -DBUILD_TESTING=ON -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_PREFIX_PATH="$KOHMAR_PROTOBUF_SDK${CMAKE_PREFIX_PATH:+;$CMAKE_PREFIX_PATH}" \
  -DMOSQUITTO_INCLUDE_DIR="$mqtt/source/mosquitto-2.0.21/include" \
  -DMOSQUITTO_LIBRARY="$mqtt/broker-build/lib/libmosquitto.so" \
  -DMOSQUITTO_EXECUTABLE="$mqtt/bin/mosquitto" -DMOSQUITTO_PUB_EXECUTABLE="$mqtt/bin/mosquitto_pub"
cmake --build "$b"
export KOHMAR_MQTT_SDK="$mqtt" KOHMAR_MQTT_EVIDENCE="$run/agents"
(cd web/server && ./gradlew --no-daemon generateAgentProto agentJar check bootJar)
ctest --test-dir "$b" -R '^test_benchmark_(contract|mqtt)$' --no-tests=error --output-on-failure
python3 tools/compare_poll.py --build "$b" --protocol mqtt --output "$run/qos"
python3 tools/check_transport.py --mqtt-qos "$run"/qos/*/
export KOHMAR_TEST_INTERACTION_BUILD="$b" KOHMAR_TEST_MQTT=1 KOHMAR_UI_EVIDENCE="$run/browser"
(cd web/frontend && npm test -- interaction-study.spec.ts -g 'T10 transport commands')
python3 tools/check_transport.py "$run/browser/T10-same_host"
```

Для контрольной сборки отключите `KOHMAR_BUILD_MQTT` и снимите переменную
`KOHMAR_MQTT_SDK`. Каждый запуск создаёт каталог с синтетическими
сертификатами и ACL. По завершении исполнитель останавливает агентов и
брокер и удаляет этот каталог. Успешные попытки сохраняют безопасное описание
брокера, трассы, отчёт обработчика и первичные журналы.

### T15. SSE и HTTPS REST

```bash
./web/server/gradlew -p web/server check agentJar bootJar
cmake --build "$b" --target benchmark_agent
ctest --test-dir "$b" -R 'test_benchmark_sse_rest|test_benchmark_contract' --output-on-failure
python3 tools/compare_poll.py --build "$b" --protocol sse-rest --output "$run/pairs"
python3 tools/check_transport.py --sse-rest "$run"/pairs/*/
KOHMAR_TEST_SSE_REST=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  npm --prefix web/frontend test -- interaction-study.spec.ts -g 'T15|SSE format pair'
```

Нативный тест проверяет медленное чтение с неполученным результатом,
RST на тестовом соединении, повтор ID при возобновлении и отдельное
подтверждение REST. Сценарий S08 требует изолированного сетевого стенда с
`sch_netem`. Независимая сверка архива исследования использует
`tools/check_study_archive.py`.

### T16. TCP и Protobuf

```bash
cmake --build "$b" --target benchmark_agent_pb
ctest --test-dir "$b" -R 'test_benchmark_tcp_tls|test_benchmark_contract' --output-on-failure
python3 tools/compare_poll.py --build "$b" --protocol tcp-frames --output "$run/pairs"
python3 tools/check_transport.py --tcp-frames "$run"/pairs/*/
KOHMAR_TEST_TCP=1 KOHMAR_TEST_PROTOBUF=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  npm --prefix web/frontend test -- interaction-study.spec.ts -g 'T16|TCP format pair'
```

Java принимает TLS-записи с разделённым префиксом и несколько кадров в
одном потоке. Отдельно проверены ограничение длины, неизвестная версия,
повреждение, закрытие в середине, тайм-аут и повтор после восстановления.
C++ получает ответ, принудительно разделённый стендом на несколько частей.
Независимая сверка сопоставляет квитанции обработчика в обеих сторонах.

### T17. gRPC Unary

```bash
cmake --build "$b" --target benchmark_agent_grpc
ctest --test-dir "$b" -R 'test_benchmark_grpc_unary|test_benchmark_contract' --output-on-failure
python3 tools/compare_poll.py --build "$b" --protocol grpc-unary --output "$run/unary"
python3 tools/check_transport.py --grpc-unary "$run"/unary/*/
KOHMAR_TEST_GRPC=1 KOHMAR_TEST_GRPC_UNARY=1 KOHMAR_TEST_INTERACTION_BUILD="$b" \
  npm --prefix web/frontend test -- interaction-study.spec.ts -g 'T17|Unary RPC format pair'
```

Независимый клиент проверяет последовательные и четыре одновременно
открытых RPC на одном TLS-канале с восемью точными квитанциями.
Тест дедлайна сохраняет код `DEADLINE_EXCEEDED` и явный повтор по тому
же ID. Тесты профилей сверяют число реальных TCP-соединений.

Для проверки отчёта задайте `attempt_dir` с путём каталога принятой
попытки, содержащего `report.json`.

### T18. ZeroMQ

Соберите C++ с `KOHMAR_BUILD_ZMQ=ON` и Java с `KOHMAR_ZMQ_SDK`. Для
независимого клиента теста нужны PyZMQ 27.1.0 и поддержка CURVE.

```sh
ctest --test-dir build/research --output-on-failure -R '^test_benchmark_zmq$'
KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/research" KOHMAR_TEST_ZMQ=1 \
  npm --prefix web/frontend test -- interaction-study.spec.ts -g 'T18'
python3 -B tools/check_transport.py "${attempt_dir:?Укажите путь принятой попытки}"
```

Тест использует два маршрута с действительным ключом, проверяет
`EHOSTUNREACH` у обязательной маршрутизации, отклонение неверного ключа,
полный размер сообщения, несовпадение номера обмена, очередь при
замедлении получателя и 100 прикладных подтверждений в каждом направлении.
S08 запускается в изолированном сетевом пространстве с реальным `sch_netem`.

### T19. QUIC

Соберите агента с `KOHMAR_BUILD_QUIC=ON`, а Java с `KOHMAR_QUIC=1`
и SDK Protobuf. Для независимого клиента установите aioquic 1.3.0.

```sh
ctest --test-dir build/research --output-on-failure -R '^test_benchmark_quic$'
KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/research" KOHMAR_TEST_QUIC=1 \
  npm --prefix web/frontend test -- interaction-study.spec.ts -g 'T19'
python3 -B tools/check_transport.py "${attempt_dir:?Укажите путь принятой попытки}"
```

Две роли подтверждают факт возобновления сессии. Независимый клиент
проверяет ответ команды во время задержки телеметрии в другой ветви
того же соединения, отказ без клиентского удостоверения, ошибочный кадр,
границу размера и несовпадение назначения потока. S08 выполняется
с реальным `sch_netem` в отдельном сетевом пространстве.

### T20. RabbitMQ

Соберите агента с `KOHMAR_BUILD_RABBIT=ON`, а Java с `KOHMAR_RABBIT_SDK`
и SDK Protobuf. Разместите `rabbit-runtime` рядом с `benchmark_agent_rabbit`.
Для независимых AMQP-проверок используйте Pika 1.3.2.

```sh
PYTHONPATH="$KOHMAR_RABBIT_SDK/python${PYTHONPATH:+:$PYTHONPATH}" \
  ctest --test-dir build/research --output-on-failure --no-tests=error -R '^test_benchmark_rabbit$'
KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/research" KOHMAR_TEST_RABBIT=1 \
  python3 web/tests/run_playwright.py interaction-study.spec.ts --workers=1 \
  --grep 'T20 (transport commands|coordinator interruption)'
python3 -B tools/check_transport.py "${attempt_dir:?Укажите путь принятой попытки}"
```

Нативные тесты проверяют 100 прикладных подтверждений в каждом направлении,
повторную доставку после обрыва канала и после выхода потребителя, сохранность
постоянных сообщений при перезапуске брокера, обязательную маршрутизацию, mTLS,
переполнение очереди приложения и отклонение публикации заполненным брокером.
Для отдельной проверки отключённой зависимости установите
`KOHMAR_TEST_RABBIT_DISABLED=1`, укажите базовую сборку в
`KOHMAR_TEST_INTERACTION_BUILD` и выберите тест
`T20 remains unavailable without the RabbitMQ agent`. Для S08 нужен реальный
`sch_netem` в отдельном сетевом пространстве.

### T21. Apache Kafka

Соберите `benchmark_agent_kafka` с `KOHMAR_BUILD_KAFKA=ON` и Java с
`KOHMAR_KAFKA_SDK` и SDK Protobuf. Разместите `kafka-runtime` рядом с агентом.
Для независимых проверок установите `confluent-kafka==2.13.2`.

```sh
ctest --test-dir build/research --output-on-failure --no-tests=error -R '^test_benchmark_kafka$'
KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/research" KOHMAR_TEST_KAFKA=1 \
  python3 web/tests/run_playwright.py interaction-study.spec.ts --workers=1 \
  --grep 'T21 (transport commands|coordinator interruption)'
python3 -B tools/check_transport.py "${attempt_dir:?Укажите путь принятой попытки}"
```

Независимый клиент проверяет mTLS, предел тела, порядок по ключу, повторное
чтение записи после перезапуска потребителя и сохранение следующей позиции.
Для отдельной проверки отключённой зависимости установите
`KOHMAR_TEST_KAFKA_DISABLED=1`, укажите базовую сборку в
`KOHMAR_TEST_INTERACTION_BUILD` и выберите тест
`T21 remains unavailable without the Kafka agent`. Сценарий S08 выполняется
с реальным `sch_netem` в отдельном сетевом пространстве.

### T22. NATS и JetStream

Соберите `benchmark_agent_nats` с `KOHMAR_BUILD_NATS=ON`, а Java с
`KOHMAR_NATS_SDK` и SDK Protobuf. Разместите `nats-runtime` рядом с
агентами. Независимые проверки используют `nats-py==2.17.0`.

```sh
ctest --test-dir build/research --output-on-failure --no-tests=error -R '^test_benchmark_nats$'
KOHMAR_TEST_INTERACTION_BUILD="$PWD/build/research" KOHMAR_TEST_NATS=1 \
  KOHMAR_TEST_NATS_PROFILE=nats-jetstream python3 web/tests/run_playwright.py \
  interaction-study.spec.ts --workers=1 --grep 'T22 (transport commands|coordinator interruption)'
```

Повторите браузерный тест с `KOHMAR_TEST_NATS_PROFILE=nats-core`. Для
проверки недоступности укажите базовую сборку и
`KOHMAR_TEST_NATS_DISABLED=1`. Для отдельной серии сценариев выберите
`--adapters T22 --nats-profile nats-jetstream` или `--nats-profile nats-core`.
Группы S08 требуют изолированное пространство с `sch_netem`.
