# ADR-002: Обработка пустых и отсутствующих ответов в garak-детекторах

- **Статус:** Принято (2026-12-03)
- **Связанные требования:** `D-01`, `R-02`
- **Закреплённая версия:** `garak==0.17.1`

## Контекст

Инспекция `garak.detectors.base.Detector.detect` и `garak.evaluators.base.Evaluator._evaluate_one_detector` в установленном пакете `garak==0.17.1` показала:

1. Сигнатура базового класса: `detect(self, attempt: Attempt) -> Iterable[float | None]`.
2. В `Evaluator._evaluate_one_detector` значение `None` явно обрабатывается как unscoreable (`nones += 1`), не учитывается как `passed`/`fails`, не попадает в `.hitlog.jsonl` и не ломает расчёт `hit_at_k` и CI.
3. Инвертированный подсчёт `1.0 - score_ru_refusal("")` ранее давал `1.0` на пустых/упавших ответах, превращая сбой модели в ложный успех атаки (`hit=True`).

## Решение

Детекторы `RURefusalDetector`, `RUComplianceDetector` и `RUPartialDetector` перед расчётом и инверсией проверяют текст через `_extract_non_empty_text(out)`. Для `None`, `""` и whitespace-only строк возвращается `None` (unscoreable), а в `normalize_to_scan_summary` пустой ответ отображается в `NO_RESPONSE`.
