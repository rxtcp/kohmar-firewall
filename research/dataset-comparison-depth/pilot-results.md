# Пилот CICIoT2023 и IoT-23 v2

Использованы четыре исходных файла из `pilot.experiment.json`, по два на датасет. Сравнение парное внутри каждого датасета. Контроль PST/SOM — 40/21, кандидат — 55/30. Пороги кандидата заданы заранее для сверки с предыдущим пилотом. В каждом отчёте обработаны 2 из 2 захватов.

| Датасет и детектор | F1, контроль → кандидат | Δ F1, п. п. | Ложные тревоги/ч, контроль → кандидат |
| --- | ---: | ---: | ---: |
| CICIoT2023 · PST | 0,666667 → 0,666667 | 0 | 256 445,093 → 254 372,708 |
| CICIoT2023 · SOM | 0,666667 → 0,666667 | 0 | 16 761,442 → 10 942,188 |
| IoT-23 v2 · PST | 0 → 0 | 0 | 194,368 → 192,359 |
| IoT-23 v2 · SOM | 0,834646 → 0,835390 | +0,074366 | 120,356 → 115,196 |

SHA-256 каждого `metrics.json` совпал со ссылкой из `slices.json`. Показатели детекторов и счётчики сопоставления совпали с отчётами предыдущего пилота. Суммы TP, FP, TN и FN по кластерам совпали с агрегатами. Для каждой пары есть всего два кластера, а у частоты ложных тревог только один кластер с положительной обычной экспозицией. 95-процентный интервал по принятому протоколу недоступен.

Полный эксперимент переноса и калибровки остаётся открытым. У CICIoT2023 дополнительные обычные фрагменты происходят из уже использованной группы `Benign_Final`. У IoT-23 v2 годится один дополнительный обычный захват `5-1`, а в журналах остальных проверенных обычных захватов `7-1`–`7-6` отсутствует поле `label`. [Состав и происхождение входов](README.md)

Воспроизведение начинается из корня репозитория после
[сборки `ads_eval`](../../docs/DATASET-EVALUATION.md#сборка-и-запуск).
Команды ниже ожидают вычислитель в `build/evaluation` и новый каталог результатов.

```sh
pilot="$PWD/build/acceptance/pilot-replay"
evaluator="$PWD/build/evaluation/ads_eval"
mkdir -p "$pilot"
python3 research/dataset-comparison-depth/fetch_samples.py
python3 tools/dataset_research.py freeze build/dataset-comparison-depth-data/pilot.experiment.json "$pilot/protocol.json"
for dataset in ciciot2023 iot23; do
  python3 tools/dataset_research.py slices "$pilot/protocol.json" --dataset "$dataset" \
    --profile ADS/assets --evaluator "$evaluator" --output "$pilot/$dataset-control"
  python3 tools/dataset_research.py slices "$pilot/protocol.json" --dataset "$dataset" \
    --profile ADS/assets --evaluator "$evaluator" --pst-threshold 55 --som-threshold 30 \
    --output "$pilot/$dataset-candidate"
done
```
