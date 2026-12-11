# Dziennik defektów

Każdy prawdziwy FAIL wykryty przez testy w trakcie pracy.

| ID | Test | Objaw | Przyczyna | Poprawka | Commit |
|---|---|---|---|---|---|
| D-01 | `tests/unit/test_scanner.py::test_private_key_block_reports_header_only` | Blok PEM dawał 4 znaleziska: `PRIVATE_KEY` + 3× `HIGH_ENTROPY` (każda linia base64 treści klucza zgłoszona osobno) | Reguła entropii oceniała linie niezależnie i nie wiedziała, że linie należą do klucza już zgłoszonego nagłówkiem; ten sam sekret raportowany wielokrotnie (szum → ryzyko R3) | Skaner pamięta stan „wewnątrz bloku PEM” aż do stopki lub pierwszej linii, która nie wygląda jak base64 (brak stopki nie wyłącza skanu reszty pliku); nagłówek w jednej linii (JSON) zajmuje resztę linii. Dodano 2 testy regresji | `f6bd970` |
