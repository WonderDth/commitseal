# Przypadki testowe

Każdy przypadek ma pola: ID, wymaganie, cel, warunki wstępne, dane, kroki, oczekiwane, rzeczywiste, status
i test pytest. Kolumny „rzeczywiste” i „status” pochodzą z uruchomienia `python -m pytest -q <testy z kolumny „Test pytest”>`
(2026-12-12); liczba w nawiasie to zaliczone przypadki po parametryzacji. Pełne wyjście:
[`wyniki_surowe/pytest_pelny.txt`](wyniki_surowe/pytest_pelny.txt).

Fałszywe sekrety pochodzą z `tests/helpers/fake_secrets.py` (budowane w runtime, stały seed).

## Przegląd

| ID | REQ / RISK | Poziom | Technika | Test pytest | Status |
|---|---|---|---|---|---|
| TC-01 | REQ-01 / R1 | unit | EP, BVA | `tests/unit/test_rules.py::test_vendor_rule_*` | PASS (22) |
| TC-02 | REQ-01, REQ-02 / R3 | unit | BVA | `tests/unit/test_entropy.py` | PASS (12) |
| TC-03 | REQ-01 / R1 | unit | BVA, EP | `tests/unit/test_rules.py::test_generic_assignment_*` | PASS (8) |
| TC-04 | REQ-02 / R3 | unit | EP | `tests/unit/test_filters.py` | PASS (24) |
| TC-05 | REQ-03 / R2 | unit, property | BVA, Hypothesis | `tests/unit/test_masking.py`, `test_properties.py::test_mask_never_reveals_tail` | PASS (4) |
| TC-06 | REQ-05 / R9 | unit | BVA | `tests/unit/test_scanner.py::test_binary_detection_window`, `test_size_limit_boundary` | PASS (4) |
| TC-07 | REQ-08 / R12 | unit | EP | `tests/unit/test_scanner.py::test_encodings_line_and_column` | PASS (3) |
| TC-08 | REQ-02 / R3 | unit, BDD | tablica decyzyjna | `tests/unit/test_policy.py`, `tests/bdd/` | PASS (16) |
| TC-09 | REQ-03 / R10 | unit | przejścia stanów | `tests/unit/test_baseline.py` | PASS (14) |
| TC-10 | REQ-05 / R6 | system | Mock, monkeypatch | `tests/unit/test_cli.py::test_internal_error_exit_code_2`, `test_invalid_env_config_exit_code_2`, `test_git_missing_exit_code_2`, `test_unknown_option_exit_code_2`, `tests/unit/test_config.py` | PASS (12) |
| TC-11 | REQ-06 / R3 | system | EP | `tests/unit/test_cli.py::test_finding_message_format`, `test_json_output_keys_and_no_secret` | PASS (2) |
| TC-12 | REQ-01, REQ-05 / R4, R6 | integration, E2E | scenariusz | `tests/integration/` | PASS (7) |

---

## TC-01. Klucze dostawców

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01 (R1) |
| Cel | Każda z 5 reguł dostawców wykrywa poprawny klucz i odrzuca warianty niepoprawne |
| Warunki wstępne | Moduł `rules.py` |
| Dane | Poprawny klucz każdej reguły; klucz o 1 znak za krótki; zła wielkość liter; klucz osadzony w słowie; klucz o 1 znak za długi |
| Kroki | Dopasowanie wzorca reguły do linii `x = <klucz>` |
| Oczekiwane | Poprawny klucz dopasowany w całości; za krótki, ze złą wielkością liter albo osadzony nie jest dopasowany (poza osadzonym PEM); o 1 znak za długi: AWS i GitHub nie, Slack i Stripe tak |
| Rzeczywiste | Zgodne z oczekiwanym (22/22 PASS) |
| Status | PASS |

## TC-02. Wartości brzegowe entropii

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01, REQ-02 (R3) |
| Cel | Próg 4,0 bit/znak i minimalna długość tokenu 20 |
| Warunki wstępne | Próg domyślny 4,0 |
| Dane | (3,99; 30), (4,00; 30), (4,01; 30), (4,5; 19), (4,5; 20), (4,5; 21); znane entropie: `""`, `"aaaa"`, `"ab"*10`, 16 znaków ×2; 15 znaków po równo; 4,0 minus 1e-12 |
| Kroki | `is_high_entropy(entropy, length)`, `shannon_entropy(s)` |
| Oczekiwane | F, T, T, F, T, T; entropie 0,0 / 0,0 / 1,0 / 4,0; 15 znaków ≈ 3,907 nie jest zgłaszane; wartość z błędem float traktowana jak 4,0 |
| Rzeczywiste | Zgodne z oczekiwanym (12/12 PASS) |
| Status | PASS |

## TC-03. Hasło w przypisaniu

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01 (R1) |
| Cel | Granica długości wartości (8 znaków), wielkość liter słowa kluczowego, zgodność cudzysłowów |
| Warunki wstępne | Reguła `GENERIC_ASSIGNMENT` |
| Dane | Wartości o długości 7, 8, 9; `password`, `PASSWORD`, `hasło`, `api_key`; cudzysłowy niezgodne |
| Kroki | `scan_text` dla linii z przypisaniem |
| Oczekiwane | 7 znaków bez zgłoszenia, 8 i 9 ze zgłoszeniem; wielkość liter bez znaczenia; niezgodne cudzysłowy bez zgłoszenia |
| Rzeczywiste | Zgodne z oczekiwanym (8/8 PASS) |
| Status | PASS |

## TC-04. Wykluczenia i placeholdery

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-02 (R3), regresja D-02 i D-03 |
| Cel | Typowe niesekretne ciągi nie dają fałszywych alarmów, a sekret obok nich nadal jest wykrywany |
| Warunki wstępne | Moduł `filters.py` |
| Dane | git SHA, sha256, UUID, `sha512-…`, data URI, „metadata:”; UUID/hex osadzony w tokenie; tokeny zbudowane ze słów; placeholdery `${DB_PASSWORD}`, `changeme123`, `your_password_here` i inne |
| Kroki | `scan_text`, `contains_data_uri`, `looks_like_words` |
| Oczekiwane | Brak `HIGH_ENTROPY` i `GENERIC_ASSIGNMENT` dla wykluczeń; „metadata:” nie jest data URI; sekret obok UUID wykryty z poprawną kolumną; próg filtra słów 4,0 / 4,5 / 5,0 daje F, T, T |
| Rzeczywiste | Zgodne z oczekiwanym (24/24 PASS) |
| Status | PASS |

## TC-05. Maskowanie

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-03 (R2) |
| Cel | Wynik maskowania nie zawiera więcej niż 4 pierwszych znaków sekretu |
| Warunki wstępne | Moduł `masking.py`; Hypothesis, 500 przykładów |
| Dane | Sekret 7- i 8-znakowy, nagłówek klucza prywatnego, losowe ciągi |
| Kroki | `mask_secret` |
| Oczekiwane | 7 znaków daje `…(7 znaków)`, 8 znaków daje 4 znaki + `…(8 znaków)`; klucz prywatny to sam nagłówek; `secret[4:]` nigdy w wyniku |
| Rzeczywiste | Zgodne z oczekiwanym (4/4 PASS, w tym 500 przykładów Hypothesis) |
| Status | PASS |

## TC-06. Plik binarny i limit rozmiaru

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-05 (R9) |
| Cel | Okno detekcji binarnej 8192 B i limit 1 MiB |
| Warunki wstępne | Ustawienia domyślne |
| Dane | NUL na indeksie 8191 i 8192; pliki 1 048 576 i 1 048 577 B z kluczem |
| Kroki | `scan_bytes`, `scan_file` |
| Oczekiwane | NUL na 8191 daje `SKIPPED_BINARY`, na 8192 plik jest skanowany; 1 048 576 B skanowany, 1 048 577 B daje `SKIPPED_TOO_LARGE` |
| Rzeczywiste | Zgodne z oczekiwanym (4/4 PASS) |
| Status | PASS |

## TC-07. Kodowania

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-08 (R12) |
| Cel | BOM, CRLF i cp1250 nie przerywają skanu i nie psują pozycji |
| Warunki wstępne | `scan_bytes` |
| Dane | UTF-8 z BOM (klucz w linii 1), CRLF (linia 3), cp1250 z polskimi znakami (linia 2) |
| Kroki | `scan_bytes` dla każdego bufora |
| Oczekiwane | Brak wyjątku; linie 1 / 3 / 2, kolumna 5 |
| Rzeczywiste | Zgodne z oczekiwanym (3/3 PASS) |
| Status | PASS |

## TC-08. Tablica decyzyjna

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-02 (R3) |
| Cel | Każda reguła TD1..TD7 daje właściwy werdykt; tablica jest kompletna |
| Warunki wstępne | Moduł `policy.py`; BDD przez prawdziwe CLI |
| Dane | 7 wierszy tablicy (typ reguły, baseline, znacznik, `--strict`), każde „dowolny” w obu wariantach |
| Kroki | `decide(...)`; scenariusz BDD tworzy plik, opcjonalnie robi `baseline accept` i uruchamia `scan --format json` |
| Oczekiwane | TD1 BLOCK, TD2 BLOCK z podpowiedzią o baseline, TD3 IGNORE, TD4 WARN, TD5 BLOCK, TD6 IGNORE, TD7 IGNORE; 16 kombinacji bez nakładania |
| Rzeczywiste | Zgodne z oczekiwanym (16/16 PASS) |
| Status | PASS |

## TC-09. Baseline i przejścia stanów

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-03 (R10) |
| Cel | Wyjątek wymaga uzasadnienia, plik nie zawiera sekretu, przejścia stanów zgodne z planem |
| Warunki wstępne | Stała data `added` |
| Dane | ST1 NOWE + accept z uzasadnieniem; ST2 NOWE + accept bez uzasadnienia; ST3 NOWE + usunięcie sekretu; ST4 ZAAKCEPTOWANE + usunięcie; ST5 ZAAKCEPTOWANE + zmiana wartości; ST6 NIEAKTUALNE + powrót sekretu; accept nieobecnego fingerprintu |
| Kroki | `accept`, `classify`, `audit`, `save_baseline`, `load_baseline` |
| Oczekiwane | Stany: ZAAKCEPTOWANE / NOWE (odmowa) / brak / NIEAKTUALNE / NIEAKTUALNE + NOWE / ZAAKCEPTOWANE; przejście niedozwolone i zepsuty plik kończą się błędem; w pliku tylko fingerprint |
| Rzeczywiste | Zgodne z oczekiwanym (14/14 PASS) |
| Status | PASS |

## TC-10. Fail-closed

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-05 (R6) |
| Cel | Każdy błąd narzędzia kończy się kodem 2 |
| Warunki wstępne | `monkeypatch` funkcji skanującej i zmiennych środowiskowych; `Mock` runnera gita |
| Dane | Wyjątek wewnętrzny z sekretem w treści; `COMMITSEAL_ENTROPY_THRESHOLD=abc` i `-1`; runner rzucający `FileNotFoundError`; nieznana opcja w wierszu poleceń |
| Kroki | `cli.main([...])` |
| Oczekiwane | Kod 2; komunikat bez treści wyjątku; nazwa zmiennej w komunikacie; „nie znaleziono git”; git wywołany z listą argumentów |
| Rzeczywiste | Zgodne z oczekiwanym (12/12 PASS) |
| Status | PASS |

## TC-11. Format komunikatu

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-06 (R3) |
| Cel | Komunikat pozwala naprawić problem bez dokumentacji |
| Warunki wstępne | Plik z kluczem AWS w linii 2, kolumnie 7 |
| Dane | Format `text` i `json` |
| Kroki | `scan app.py` |
| Oczekiwane | `app.py:2:7  [AWS_ACCESS_KEY]  AKIA…(20 znaków)  → <instrukcja>`; JSON z 8 kluczami; brak `key[4:]` |
| Rzeczywiste | Zgodne z oczekiwanym (2/2 PASS) |
| Status | PASS |

## TC-12. Indeks Git i hook E2E

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01, REQ-05 (R4, R6) |
| Cel | Skanowana jest treść z indeksu; hook blokuje prawdziwy `git commit` |
| Warunki wstępne | Repozytorium w `tmp_path`, odcięta konfiguracja globalna gita |
| Dane | Klucz tylko na dysku / tylko w indeksie; usunięty plik; nazwa `zażółć gęślą.txt`; istniejący cudzy hook |
| Kroki | `git add`, zmiana na dysku, `scan --staged`; `install-hook`, `git commit` z kluczem, poprawka, ponowny `git commit` |
| Oczekiwane | Czysty indeks daje kod 0, klucz w indeksie kod 1; usunięty plik ignorowany; cudzy hook nienadpisany bez `--force`; commit z kluczem odrzucony z zamaskowanym kluczem, po poprawce przechodzi |
| Rzeczywiste | Zgodne z oczekiwanym (7/7 PASS) |
| Status | PASS |
