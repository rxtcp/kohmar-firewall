# Покрытие исследовательской поставки Java/C++

Таблица связывает каталог v1, функциональные проверки, первичные данные и версии.
Подробные протоколы A1–A7, предыдущие ревизии и хеши доступны в журнале. `demos`
обозначает каталог `deployment-final/demos` в архиве этапа 18. В нём у каждого семейства
есть запрос, исходный ZIP, журнал попытки и результат независимого пересчёта.
[План и журнал приёмки](JAVA-CPP-BENCHMARK-PLAN.md) ·
[Запуск исследовательского профиля](WEB-OPERATIONS.md#установить-исследовательский-профиль)

`C` обозначает CTest, `W` — UI или веб-контракт, `D` — установленный комплект,
`V` — фактический Linux-стенд. В именах тестов C опущен общий префикс
`test_benchmark_`. Базовые агенты собраны GCC 14.2, Qt 6.8.2 и JDK 25.0.5.1.

## Форматы данных

Уровень `codec` использует `materialized-v1` на `same_host`. Для каждого языка
отдельно измеряются `encode`, `encode_reuse`, `decode` и контрольный цикл.
В K05 и K06 также измеряются `validate` и `read_fields`. Байты и значения
сверяются на общем корпусе. Доступность
опционального SDK проверяется независимо от JSON.
[Контракт v1 кодеков](../contracts/benchmark/v1/codec/README.md)

| Технология | Уровень | Сценарий | Тест | Артефакт | Версия | Статус |
| --- | --- | --- | --- | --- | --- | --- |
| K01 JSON | codec | Кодирование, чтение, контроль | C `codec_json`, D | `demos/K01`, этап 08 | Qt/JDK, схема v1 | Функционально проверен |
| K02 Protobuf | codec | Оба языка, границы сообщения | C `codec_protobuf`, D | `demos/K02`, этап 08 | protoc 33.5, C++ 6.33.5, Java 4.33.5 | Функционально проверен |
| K03 MessagePack | codec | Карта, бинарные данные, u64 | C `codec_msgpack`, D | `demos/K03`, `k03-evidence.tar.gz` | C++ 7.0.0, Java 0.9.12, msgpack 1.2.4 | Функционально проверен |
| K04 CBOR | codec | Канонический CTAP2 и границы типов | C `codec_cbor`, D | `demos/K04`, `k04-evidence.tar.gz` | Qt 6.8.2, Java 4.5.5, cbor2 5.9.0 | Функционально проверен |
| K05 FlatBuffers | codec | Материализация строк и полей, проверка буфера | C `codec_flatbuffers`, D | `demos/K05`, `k05-evidence.tar.gz` | 25.2.10 в обоих языках | Функционально проверен |
| K06 Cap’n Proto | codec | Чтение сегментов и пределы указателей | C `codec_capnp`, D | `demos/K06`, `k06-evidence.tar.gz` | C++ 1.1.0, Java 0.1.16 | Функционально проверен |
| K07 Двоичный v1 | codec | Длины полей, порядок байтов и контрольная сумма | C `codec_binary`, D | `demos/K07`, `k07-evidence.tar.gz` | Контракт v1, Qt/JDK | Функционально проверен |

## Обмен и вызовы

Для `transport` единица подтверждения — результат обработчика с исходным ID.
T01–T05, T14–T17 допускают сетевое размещение с двумя узлами при наличии
совместимых подключённых агентов. T06, T07, T12 и T13 требуют один хост.
Для T10 и T18–T22 поставляется стенд на одном хосте. T08, T09 и T11 работают
в одном процессе `java_native`, единица подтверждения `local`.
[Схема каталога](../contracts/benchmark/v1/scenarios.json)

| Технология | Уровень | Сценарий | Тест | Артефакт | Версия | Статус |
| --- | --- | --- | --- | --- | --- | --- |
| T01 HTTPS JSON | transport, firewall | Pull, mTLS, оба направления | C `t01`, D, V этапа 14 | `demos/T01`, `two-nodes`, `stage14-evidence.tar.gz` | Qt/JDK, TLS 1.3 | Обмен и Firewall проверены |
| T02 HTTPS Protobuf | transport, firewall | Тот же прикладной обмен с Protobuf | C `transport_protobuf`, D, V этапа 14 | `demos/T02`, `stage14-evidence.tar.gz` | Protobuf 33.5/4.33.5 | Обмен и Firewall проверены |
| T03 WSS JSON | transport | Постоянное соединение, повтор | C `wss`, D | `demos/T03`, этапы 09 и 12 | Qt/JDK, RFC 6455 | Функционально проверен |
| T04 WSS Protobuf | transport | Постоянное соединение и прямой контроль | C `wss_protobuf`, D | `demos/T04`, `two-nodes`, `stage17-common-evidence.tar.gz` | Protobuf 33.5/4.33.5 | Функционально проверен |
| T05 gRPC TCP | transport | Поток, два направления, сравнение с T13/T17 | C `grpc`, D | `demos/T05`, `two-nodes`, парные серии T13/T17 | gRPC 1.78.0 | Функционально проверен |
| T06 UDS Protobuf | transport | Локальный сокет и права пользователя | C `uds`, D | `demos/T06`, этапы 10 и 12 | AF_UNIX, Protobuf 33.5/4.33.5 | Функционально проверен |
| T07 mmap | transport | Кольцо, переполнение, очистка | C `mmap`, `ipc_ring`, D | `demos/T07`, этапы 10 и 12 | ABI кольца v1, JDK 25 | Функционально проверен |
| T08 JNI | native | Вызов C++ из Java и накладные расходы | C `native_calls`, D | `demos/T08`, `t11-evidence.tar.gz` | JNI JDK 25, ABI v1 | Функционально проверен |
| T09 FFM | native | Вызов на той же библиотеке C++ | C `ffm_calls`, D | `demos/T09`, `t11-evidence.tar.gz` | FFM JDK 25, ABI v1 | Функционально проверен |
| T10 MQTT | transport | QoS 0/1/2, отдельная квитанция приложения | C `mqtt`, D, V | `demos/T10`, `stage11-evidence.tar.gz`, `stage17-common-evidence.tar.gz` | Mosquitto 2.0.21, Paho 1.2.5 | Функционально проверен |
| T11 JNA | native | Парный контроль JNI/FFM и запуск в контейнере с `noexec` на `/tmp` | C `jna_calls`, D | `demos/T11`, `runtime-probes-portable.log`, `t11-evidence.tar.gz` | JNA 5.19.1, ABI v1 | Функционально проверен |
| T12 UDS JSON | transport | Сравнение форматов на том же сокете | C `uds_json`, D | `demos/T12`, `t12-evidence.tar.gz` | AF_UNIX, Qt/JDK | Функционально проверен |
| T13 gRPC UDS | transport | AF_UNIX без TCP, тест Netty Epoll | C `grpc_uds`, D | `demos/T13`, `runtime-probes-portable.log`, `t13-evidence.tar.gz` | gRPC 1.78.0, Netty Epoll | Функционально проверен |
| T14 HTTPS long poll | transport | Пустое ожидание, разрыв, повтор команды | C `long_poll`, D, V | `demos/T14`, `t14-evidence.tar.gz` | Qt/JDK, HTTPS JSON | Функционально проверен |
| T15 SSE/REST | transport | Возобновление потока и POST результата | C `sse_rest`, D, V | `demos/T15`, `t15-evidence.tar.gz` | Qt/JDK, SSE и HTTPS JSON | Функционально проверен |
| T16 TCP TLS | transport | Явный прикладной фрейм и mTLS | C `tcp_tls`, D, V | `demos/T16`, `t16-evidence.tar.gz` | TLS 1.3, Protobuf 33.5/4.33.5 | Функционально проверен |
| T17 gRPC unary | transport | `unary-reuse`, `unary-cold`, контроль T05 | C `grpc_unary`, D, V | `demos/T17`, `t17-evidence.tar.gz` | gRPC 1.78.0 | Функционально проверен |
| T18 ZeroMQ | transport | DEALER/ROUTER, CURVE, очередь | C `zmq`, D, V | `demos/T18`, `t18-evidence.tar.gz` | libzmq 4.3.5, JeroMQ 0.6.0 | Функционально проверен |
| T19 QUIC | transport | Двунаправленный поток, лимиты и разрыв UDP | C `quic`, D, V | `demos/T19`, `t19-evidence.tar.gz` | Go 1.26.12, quic-go 0.67.0 | Функционально проверен |
| T20 RabbitMQ | transport | Durable, confirms, ручной ACK, повторная доставка | C `rabbit`, D, V | `demos/T20`, `t20-evidence.tar.gz` | Брокер 4.0.5, OTP 27.3.4.1, C++ 0.15.0, Java 5.39.0 | Функционально проверен |
| T21 Kafka | transport | Ключ, порядок, lag, сохранение offset, срок подтверждения | C `kafka`, D, V | `demos/T21`, `deployment-final/kafka-both-directions.json`, `t21-evidence.tar.gz` | Брокер/Java 4.2.0, librdkafka 2.8.0 | Функционально проверен |
| T22 NATS/JetStream | transport | Core без подписчика, JetStream с хранением и повторами | C `nats`, D, V | `demos/T22`, `t22-evidence.tar.gz`, `stage17-common-evidence.tar.gz` | NATS 2.10.27, nats.c 3.10.1, jnats 2.27.0 | Оба профиля функционально проверены |

## Сценарии транспорта

Сценарии применяются по ограничениям реестра. S01–S06 допускают два узла для
сетевых адаптеров, если это разрешает строка каталога. S07–S10 проверяются
на одном хосте. S08 требует изолированное сетевое пространство и эффективный
`sch_netem`. Для локальных вызовов используется собственный набор испытаний.

| Технология | Уровень | Сценарий | Тест | Артефакт | Версия | Статус |
| --- | --- | --- | --- | --- | --- | --- |
| Плановая нагрузка | transport | S01 Простой | C `scenario_idle`, W | `native-reconciled.json`, `stage12-evidence.tar.gz` | Реестр v1 | Короткая проверка пройдена |
| Телеметрия | transport | S02 Штатный поток | C `scenario_normal`, W | `native-reconciled.json`, `stage12-evidence.tar.gz` | Реестр v1 | Короткая проверка пройдена |
| Очередь | transport | S03 Всплеск тревог | C `scenario_alert_burst` | `native-reconciled.json`, `stage12-evidence.tar.gz` | Реестр v1 | Короткая проверка пройдена |
| Команды | transport | S04 Повтор, отказ, тайм-аут | C `scenario_scheduled_commands` | `native-reconciled.json`, `stage12-evidence.tar.gz` | Реестр v1 | Короткая проверка пройдена |
| Правила, модель | transport | S05 Изменения и конфликты версий | C `scenario_rules_and_model` | `native-reconciled.json`, `stage12-evidence.tar.gz` | Реестр v1 | Короткая проверка пройдена |
| Два потока | transport | S06 Срочная команда при всплеске | C `scenario_mixed_workload` | `native-reconciled.json`, `stage12-evidence.tar.gz` | Реестр v1 | Короткая проверка пройдена |
| Агенты, брокеры | transport | S07 Прерывание и повтор | C `scenario_participant_faults`, `scenario_coordinator_crash`, `scenario_unplanned_coordinator_exit` | `lease-red-measured`, `lease-green`, `stage12-evidence.tar.gz` | Реестр v1, аренда с PID, boot ID и временем запуска | Короткая проверка пройдена |
| Эмуляция сети | transport | S08 Задержка, потери, отмена | V `sch_netem` с первичными квитанциями | `stage12-evidence.tar.gz`, `t20-evidence.tar.gz`–`t22-evidence.tar.gz` | Реестр v1, Linux Debian 6.12.117 | Короткая проверка пройдена |
| Планировщик | transport | S09 Масштаб | C `scenario_scale` | `native-reconciled.json`, `stage12-evidence.tar.gz`, журналы этапа 17 | Реестр v1 | Короткий контроль T01 на 1, 10, 100 и 1 000 логических источников, длительная кампания открыта |
| Журналы ресурсов | transport | S10 Длительность и ротация | C `scenario_endurance_pilot` | `native-reconciled.json`, `stage12-evidence.tar.gz`, журналы этапа 17 | Реестр v1 | Пилот проверен. T01/poll-v1 и T03/controlled доступны для запуска на 24 и 72 часа на выделенном стенде. Длительные измерения открыты |

## Границы выводов

- Уровни `codec`, `native`, `transport` и `firewall` имеют разные единицы
  измерения. Материализация объекта, локальный возврат из вызова, прикладная
  квитанция и решение ядра относятся к отдельным результатам. Для Firewall
  приняты только T01 и T02, которые прошли испытания этапа 14.
- В парах T06/T12, T05/T13, T05/T17 и T08/T09/T11 совпадали входы и порядок
  в пределах блока. Смена формата, семейства сокетов, цикла обработки,
  повторное установление TLS и способ вызова указываются рядом с результатом.
  Подробности и доказательства приведены в журнале этапа 17.
- У брокеров различаются маршрутизация, TLS, очереди, QoS, подтверждения
  публикации, политика сохранения, порядок и повторная доставка. Core NATS
  и MQTT QoS 0 могут потерять сообщение при отсутствии подписчика. Сравнение
  задержек на общем входе сохраняет эти различия как параметры протокола.
- В отчётах функциональных прогонов показатели восстанавливаются по ID
  исследования, прогона и попытки с соответствующим `plan.json`, манифестом,
  первичными журналами и отчётом проверяющего. Два контейнерных узла дают
  раздельные сетевые пространства. Гостевой Linux даёт отдельное ядро.
  Оба стенда используют оборудование одной облачной среды.
- Пилоты и парные контроли демонстрируют сбор и пересчёт показателей.
  Основная кампания и её научные выводы остаются открытыми.
  [План кампании](JAVA-CPP-BENCHMARK-CAMPAIGN.md)

**Исследование не проводилось.**
