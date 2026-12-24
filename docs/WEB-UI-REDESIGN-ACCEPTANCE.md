# Журнал приёмки редизайна веб-интерфейса Kohmar Firewall

Ветка `feat/web-ui-redesign`. База `origin/main` — `70bb4edbef07504b1636e166e805ff714f710e76`.
Работа начата в отдельном чистом рабочем дереве. Проверяемая реализация — `a0596307c9ba25a8d1a7315ad326fd4115ec449d`.
Семь исходных макетов M1–M7 открыты и проверены. Размер каждого 1536 × 1024 px.

Использованы Node.js 24.22.3, npm 11.19.1, Chromium 156.0.8078.79, OpenJDK
25.0.5.1, Gradle 9.9.3, CMake 4.5.1 и Docker 29.9.2 с временной PostgreSQL 17.
Для исходной проверки браузера использована сборка с `70bb4edb`.
Для браузерных интеграций и CTest использованы подготовленные `ads_eval`,
`test_device_link`, `benchmark_agent` и тестовые бинарники, собранные до редизайна.
Нативная часть этого изменения совпадает с базой. Сервер собран в рабочем
дереве редизайна. После сбоя загрузки Gradle Wrapper выполнена эквивалентная
команда установленным Gradle 9.9.3 с локальным кэшем.

## Карта экранов и источников

| Макет | Путь | Источник и доступность |
| --- | --- | --- |
| M1 · Обзор | Обзор → Сводка, Компоненты | Снимок устройства, история измерений и события. Последний снимок помечен при потере связи. |
| M2 · Расследование | Тревоги → номер события | Событие, запуск и связанное автоматическое правило. Действия учитывают роль, связь и возможности текущего устройства. |
| M3 · Управление | Управление → Политика, Журнал команд | Желаемая политика, подтверждённый снимок, DNS и ответы на команды. |
| M4 · Модели | Модели → Карта SOM, Настройки, Запись выборок | Снимок детекторов, версия карты, результат получения весов и подтверждённое состояние записи. |
| M5 · Аналитика | Аналитика → Трафик и ресурсы, Аудит действий | История телеметрии за выбранный период. Запрос аудита доступен администратору. |
| M6 · Датасеты | Эксперименты → Файловые эксперименты → Запуски и отчёты, Сравнение отчётов, Перенос и пороги | Артефакты задания. Сравнение и просмотр работают без подключённого устройства. |
| M7 · Java и C++ | Эксперименты → Java и C++, ссылка `?study=<ID>` | Реестр, статус задания, SSE, результаты принятых попыток. Запуск зависит от профиля и агента. |

## Этапы

В столбце «SHA» указана ревизия реализации или базы. Ссылки на файлы в
`build/web-ui-redesign/evidence/` относятся к локальному рабочему дереву.

| Этап | SHA | Статус | Команда, результаты и доказательства | Открытые критерии и ограничения |
| --- | --- | --- | --- | --- |
| 0. База и инвентаризация | `70bb4edb` | Принят | `npm test` на базовом интерфейсе прошёл 50/50. Целевой нативный CTest прошёл 14/14, включая устройство, вычислитель и Java/C++. Сценарий шести пунктов меню воспроизводит различие на исходной сборке. [Исходный Playwright](../build/web-ui-redesign/evidence/baseline-playwright.log) · [Исходные снимки](../build/web-ui-redesign/evidence/before/) · [Red](../build/web-ui-redesign/evidence/before-shots.log) | Базовый Playwright использовал профиль без дополнительных адаптеров. Короткое исследование отдельно проверено на итоговой сборке. |
| 1. Оболочка и навигация | `a0596307` | Принят | `redesign.spec.ts`, `devices.spec.ts` и прямой вход T01. Проверены клавиатура, мобильное меню, переходы, роль наблюдателя и загрузка без устройства. | — |
| 2. Обзор и диагностика | `a0596307` | Принят | `overview.spec.ts` и `operations.spec.ts`. Режим соответствует снимку. При отсутствии связи отображается последний известный режим. Схема открывает диагностику и тревоги. Пропуск разрывает линию, нулевая скорость сохраняется. [M1](../build/web-ui-redesign/evidence/screens/01-overview.png) · [360 px](../build/web-ui-redesign/evidence/screens/01-overview-360.png) | — |
| 3. Тревоги | `a0596307` | Принят | `overview.spec.ts`, `operations.spec.ts`, `devices.spec.ts`, `redesign.spec.ts`. Проверены сведения PST/SOM, переход к связанному правилу, привязка подтверждения к запуску и возврат клавиатурного фокуса. [M2](../build/web-ui-redesign/evidence/screens/02-alerts.png) · [360 px](../build/web-ui-redesign/evidence/screens/02-alerts-360.png) | — |
| 4. Управление и журнал | `a0596307` | Принят | `firewall.spec.ts`, `devices.spec.ts`, `operations.spec.ts`, `interaction-baseline.spec.ts`, `test_device_commands`. Сверены редактирование, порядок и прогноз политики. Пройдены защита, временный мониторинг, автовозврат, отказ, остановка и повторный запуск. После потери HTTP-ответа сервер принял одну команду с тем же ID. [M3](../build/web-ui-redesign/evidence/screens/03-policy.png) · [360 px](../build/web-ui-redesign/evidence/screens/03-policy-360.png) | Режимы проверены на фикстуре устройства. Стенд ядра учтён в этапе 11. |
| 5. Модели и обучение | `a0596307` | Принят | `devices.spec.ts` со штатной нативной фикстурой подтвердил сохранение порога 38 и чтение весов. `redesign.spec.ts` подтвердил состояние записи PST, результат сохранения и отмену. Браузерная фикстура также проверила валидацию при дробном пороге и смену состояний записи и сохранения SOM. [M4](../build/web-ui-redesign/evidence/screens/04-models.png) | Для записи использованы ответы браузерной фикстуры. |
| 6. Аналитика и аудит | `a0596307` | Принят | `operations.spec.ts`, `redesign.spec.ts` и браузерный сценарий с 7 и 30 днями. Проверены точные значения, пропуск, ноль, клавиатура, касание, JSON и печать. [M5](../build/web-ui-redesign/evidence/screens/05-analytics.png) · [CSV](../build/web-ui-redesign/evidence/screens/analytics.csv) · [JSON](../build/web-ui-redesign/evidence/screens/audit.json) · [PDF](../build/web-ui-redesign/evidence/screens/analytics-30d.pdf) | — |
| 7. Файловые эксперименты | `a0596307` | Принят | `experiments.spec.ts` с `ads_eval`, включая отчёт CLI, исходную оценку, разметку, бенчмарк, импорт частичного вывода, лимит загрузок и порядок ответов. Веб в Docker принял пример из руководства, получены три оценки PST и два окна SOM с тем же SHA-256, что у CLI. [Веб-отчёт](../build/web-ui-redesign/evidence/screens/06-file-report.png) · [CLI](../build/web-ui-redesign/evidence/demo-cli-run.json) | — |
| 8. Сравнение датасетов | `a0596307` | Принят | `dataset-comparison.spec.ts`, `test_dataset_evaluation` и `test_dataset_research`. Матрица 3 × 2, PST/SOM, отказы сравнения, точный источник, разрезы и импорт переноса/порогов. Выгрузка интервалов проверена на 12 парах. Для F1 получен интервал [25; 25] п. п. [M6](../build/web-ui-redesign/evidence/screens/06-matrix.png) · [360 px](../build/web-ui-redesign/evidence/screens/06-matrix-360.png) · [Совместимые и несовместимые отчёты](../build/web-ui-redesign/evidence/datasets/) · [Выгрузка интервалов](../build/web-ui-redesign/evidence/playwright-release/dataset-comparison-exports-4bf4b-orts-selected-in-the-matrix/intervals.json) | Пилот сверялся с подготовленными отчётами. Новые прогоны на полном объёме CICIoT2023 и IoT-23 v2 не выполнялись. |
| 9. Исследования Java и C++ | `a0596307` | Принят | `interaction-study.spec.ts` с агентом T01, `study-matrix.spec.ts`, `study-upgrade.spec.ts`, `test_benchmark_agents`, `test_benchmark_contract`, `test_benchmark_t01`. Проверены живой ход, восстановление SSE, остановка, возобновление после прерывания координатора, повторное открытие, первичные наблюдения и импорт архива. Автономная утилита пересчитала принятый отчёт из ZIP. [Настройка](../build/web-ui-redesign/evidence/research-live/form-1280.png) · [Ход](../build/web-ui-redesign/evidence/research-live/progress-1280.png) · [M7](../build/web-ui-redesign/evidence/research-live/results-1280.png) · [Архив](../build/web-ui-redesign/evidence/research-live/browser-portable-study.zip) · [Проверка](../build/web-ui-redesign/evidence/study-archive-verification.log) | Живые браузерные проверки использовали базовый T01. Контуры расширенных транспортов, включая Protobuf/gRPC, требуют отдельно собранных агентов. |
| 10. Сквозная приёмка | `a0596307` | Принят | Три входа в собранное приложение. `npm ci`, сборка Vite, Gradle `check bootJar agentJar`, CTest, Playwright и `git diff --check`. Проверены 360, 768 и 1440 px, клавиатура, касание, имитация масштаба 200 % через CSS zoom и текстовый контраст с axe-core. Отдельный проект Docker запущен по HTTPS и остановлен с сохранением томов. [Снимки](../build/web-ui-redesign/evidence/screens/) · [Контраст](../build/web-ui-redesign/evidence/axe-contrast-final.log) | Проверка контраста охватывает открытые состояния M1–M6 и экран недоступности Java/C++. |
| 11. Firewall с модулем ядра в ВМ | `a0596307` | Открыт | В текущей Cloud-среде ядро 6.18.64, нет `/dev/kvm`, подходящих заголовков и подтверждённого доступа к отдельному стенду или его runner. Запрос списка GitHub Actions runner вернул HTTP 403. Задание `firewall-vm` допускает ручной запуск с `main`. Браузерный скрипт ВМ адаптирован к новой навигации и проверен через `node --check`. | Firewall с модулем ядра в отдельной ВМ ещё не проверяли. Нужна отдельная Linux ВМ с совпадающими заголовками ядра и правом загружать модуль. |

## Команды и результаты

- `npm --prefix web/frontend ci` и `npm --prefix web/frontend run build` — успешно.
  [Сборка](../build/web-ui-redesign/evidence/build-final.log)
- Gradle 9.9.3, `--offline --no-daemon --max-workers=2 check bootJar agentJar` —
  73 теста, 0 ошибок, 0 пропусков. [Gradle](../build/web-ui-redesign/evidence/gradle-offline.log)
- Целевой CTest — 14 тестов, 0 ошибок, 0 пропусков.
  [CTest](../build/web-ui-redesign/evidence/native-tests.log)
  Воспроизведение из корня репозитория после сборки нативных целей.
  ```sh
  ctest --test-dir "$KOHMAR_NATIVE_BUILD" -j 2 --output-on-failure --no-tests=error \
    -R '^test_(lab_session|project_lifecycle|device_exchange|device_link|device_commands|ads_eval|eval_parity|dataset_evaluation|dataset_research|benchmark_agents|benchmark_contract|benchmark_recalculation|benchmark_t01|netlink_transport)$'
  ```
- Итоговый `npm test` с системным Chromium, `ads_eval` и `test_device_link` — 59/59, без ошибок и пропусков.
  [Playwright](../build/web-ui-redesign/evidence/playwright-release.log)
- Дополнительно `interaction-study.spec.ts` с `KOHMAR_TEST_INTERACTION_BUILD`.
  4 теста прошли. [T01 и переносимый архив](../build/web-ui-redesign/evidence/playwright-research.log) ·
  [Возобновление и результаты](../build/web-ui-redesign/evidence/playwright-research-more.log)
- Изолированный `./start.sh web` и `./stop.sh web`, порт 19443. Выполнен запрос HTTPS с CA проекта.
  [Образ соответствует сборке](../build/web-ui-redesign/evidence/docker-verification.log) · [Compose](../build/web-ui-redesign/evidence/docker-start-final.log) · [Сценарий в браузере](../build/web-ui-redesign/evidence/docker-flow-final.log) ·
  [Тома после остановки](../build/web-ui-redesign/evidence/docker-volumes-after.txt)

В проверочном прогоне добавленные тесты выявили ошибки в собственной разметке фикстуры и селекторе скрытого поля. В том же прогоне добавленный тест исчерпал квоту общего хранилища из 32 заданий. Данные фикстуры исправлены, селекторы по ролям выбирают видимые поля, временные задания интервалов удаляются после сценария. Лимит приложения сохранён.

## Сверка данных на снимках

M1–M5 используют синтетические ответы устройства и документационные IPv4-сети.
В M2 у выбранной тревоги SOM оценка 78, порог 21 и связанное подтверждённое
правило. В M5 один фрагмент измерений удалён из фикстуры, чтобы показать
разрыв. Исходные и итоговые снимки воспроизводит
[`capture.cjs`](../build/web-ui-redesign/capture.cjs) из каталога рабочей сборки.

M6 построен на четырёх подготовленных отчётах пилота `ads_eval`. Для IoT-23 v2 у
SOM F1 83,465 % и 83,539 % на 14 611 оценённых окнах, разница +0,074 п. п.
Частота ложных тревог 120,356 и 115,196 в час на тех же захватах. Для
CICIoT2023 в выборке два оценённых сценария, у обоих вариантов F1 66,667 %.
Единицы оценивания видны в матрице. Междатасетные дельты F1 для разных единиц
отклоняются с объяснением.

M7 снят во время реального T01 с двумя повторами. В каждом принято по 100
подтверждений. Исходные файлы JSON содержат события C++ и Java с идентификаторами
корреляции и временными отметками.
[Наблюдения T01 и дополнительные снимки](../build/web-ui-redesign/evidence/research-live/)
