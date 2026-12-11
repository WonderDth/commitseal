# Przypadki testowe

Format z zajęć: ID, wymaganie, cel, warunki wstępne, dane, kroki, oczekiwane, rzeczywiste, status.
Dodatkowo: poziom, technika i **docelowa nazwa testu pytest** (śledzalność RISK → REQ → TEST → RESULT).

Przypadki zaprojektowano **przed implementacją** (ETAP 1). Kolumny „rzeczywiste” i „status” zostaną
uzupełnione na podstawie faktycznie uruchomionych testów (ETAP 8).

Fałszywe sekrety we wszystkich przypadkach pochodzą z generatora `tests/helpers/fake_secrets.py`
(budowane w runtime, stały seed) — **w repozytorium nie ma dosłownych sekretów**.

## Przegląd

| ID | REQ / RISK | Poziom | Technika | Test pytest (docelowy) | Status |
|---|---|---|---|---|---|
| TC-01 | REQ-01 / R1 | unit | EP | `tests/unit/test_rules.py::test_vendor_rule_detects_valid_example` | do uzupełnienia |
| TC-02 | REQ-01 / R1 | unit | BVA, EP | `tests/unit/test_rules.py::test_vendor_rule_invalid_variants`, `test_vendor_rule_one_char_too_long` | do uzupełnienia |
| TC-03 | REQ-01, REQ-02 / R3 | unit | BVA | `tests/unit/test_entropy.py::test_is_high_entropy_boundaries` | do uzupełnienia |
| TC-04 | REQ-02 / R3 | unit | EP | `tests/unit/test_filters.py::test_high_entropy_exclusions` | do uzupełnienia |
| TC-05 | REQ-02 / R3 | unit | EP | `tests/unit/test_filters.py::test_generic_placeholders_not_reported` | do uzupełnienia |
| TC-06 | REQ-01 / R1 | unit | BVA | `tests/unit/test_rules.py::test_generic_assignment_value_length` | do uzupełnienia |
| TC-07 | REQ-03 / R2 | unit | BVA | `tests/unit/test_masking.py::test_mask_boundaries` | do uzupełnienia |
| TC-08 | REQ-05 / R9 | unit | BVA | `tests/unit/test_scanner.py::test_binary_detection_window` | do uzupełnienia |
| TC-09 | REQ-04 / R9 | unit | BVA | `tests/unit/test_scanner.py::test_size_limit_boundary` | do uzupełnienia |
| TC-10 | REQ-08 / R12 | unit | EP | `tests/unit/test_scanner.py::test_encodings_line_and_column` | do uzupełnienia |
| TC-11 | REQ-02 / R3 | unit | tablica decyzyjna | `tests/unit/test_policy.py::test_decision_table` (`TD1`..`TD7`) | do uzupełnienia |
| TC-12 | REQ-03 / R10 | unit | przejścia stanów | `tests/unit/test_baseline.py::test_accept_requires_reason`, `test_baseline_file_has_no_secret` | do uzupełnienia |
| TC-13 | REQ-03 / R10 | unit | przejścia stanów | `tests/unit/test_baseline.py::test_state_transitions` (`ST1`..`ST6`) | do uzupełnienia |
| TC-14 | REQ-05 / R6 | system | zgadywanie błędów (monkeypatch) | `tests/unit/test_cli.py::test_internal_error_exit_code_2` | do uzupełnienia |
| TC-15 | REQ-05 / R6 | system | EP | `tests/unit/test_cli.py::test_invalid_env_config_exit_code_2` | do uzupełnienia |
| TC-16 | REQ-06 / R3 | system | EP | `tests/unit/test_cli.py::test_finding_message_format` | do uzupełnienia |
| TC-17 | REQ-01 / R4 | integration | EP | `tests/integration/test_git_staged.py::test_index_vs_working_tree` (b), `test_index_vs_working_tree_clean_index_dirty_disk` (a) | do uzupełnienia |
| TC-18 | REQ-01, REQ-05 / R4, R6 | E2E | scenariusz | `tests/integration/test_e2e_hook.py::test_commit_blocked_by_hook` | do uzupełnienia |
| TC-19 | REQ-03 / R2 | property | testy własności | `tests/property/test_properties.py::test_mask_never_reveals_tail` | do uzupełnienia |
| TC-20 | REQ-04 / R5 | perf | BVA (patologia) | `tests/perf/test_perf.py::test_unclosed_password_line_under_1s` | do uzupełnienia |
| TC-21 | REQ-05 / R6 | system | Mock | `tests/unit/test_cli.py::test_git_missing_exit_code_2` | do uzupełnienia |

---

## TC-01 — wykrycie poprawnego klucza każdego dostawcy

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01 (ryzyko R1) |
| Cel | Każda z 5 reguł DOSTAWCA wykrywa poprawny przykład |
| Warunki wstępne | Moduł `rules.py`, generator `fake_secrets` |
| Dane | Po jednym wygenerowanym przykładzie: `AWS_ACCESS_KEY`, `GITHUB_TOKEN`, `SLACK_TOKEN`, `STRIPE_LIVE_KEY`, `PRIVATE_KEY` (nagłówek) |
| Kroki | 1. Wstaw przykład w linię kodu (`value = <klucz>`). 2. Dopasuj wzorzec reguły. |
| Oczekiwane | Dopasowanie równe dokładnie całemu kluczowi; dodatkowo wszystkie warianty prefiksów (ASIA, gh[pousr]_, xox[abprs]-, rk_live_, typy PEM). Numer linii i kolumny weryfikuje `test_scanner.py::test_line_and_column_are_one_based` |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-02 — odrzucenie wariantów niepoprawnych klucza dostawcy

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01, REQ-02 (R1, R3) |
| Cel | Granice wzorców: długość, wielkość liter, granica słowa `\b` |
| Warunki wstępne | jak TC-01 |
| Dane | Dla każdej reguły: klucz o 1 znak za krótki; małe litery tam, gdzie regex wymaga dużych (AWS); klucz osadzony w dłuższym słowie (np. litera przed prefiksem); klucz o 1 znak za długi |
| Kroki | `scan_text` dla każdej linii |
| Oczekiwane | Za krótki / zła wielkość liter / osadzony → brak dopasowania; wyjątek: nagłówek PEM nie ma `\b`, więc jest wykrywany także wewnątrz tekstu (pożądane). Za długi o 1 znak: AWS i GitHub (stała długość + `\b`) → brak dopasowania; Slack i Stripe (długość „co najmniej”) → dopasowanie |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-03 — wartości brzegowe decyzji o wysokiej entropii

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01, REQ-02 (R3) |
| Cel | Weryfikacja progu 4.0 i minimalnej długości 20 w `is_high_entropy` |
| Warunki wstępne | `ENTROPY_THRESHOLD = 4.0` (domyślny) |
| Dane | (3.99, 30), (4.00, 30), (4.01, 30), (4.5, 19), (4.5, 20), (4.5, 21); `shannon_entropy`: `""`, `"aaaa"`, `"ab"*10`, 16 różnych znaków ×2, 15 różnych znaków po równo |
| Kroki | Wywołanie `is_high_entropy(entropy, length)` / `shannon_entropy(s)` |
| Oczekiwane | F, T, T, F, T, T; entropie: 0.0, 0.0, 1.0, 4.0, ≈ 3.907 (→ nie zgłasza) |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-04 — wykluczenia reguły HIGH_ENTROPY

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-02 (R3) |
| Cel | Typowe niesekretne ciągi nie generują fałszywych alarmów |
| Warunki wstępne | Moduł `filters.py` |
| Dane | Git SHA (40 hex), sha256 (64 hex), UUID, wartość `sha512-…` (integrity), linia z `data:image/png;base64,…` — wszystkie generowane losowo |
| Kroki | `scan_text` dla każdej linii |
| Oczekiwane | Brak znalezisk `HIGH_ENTROPY` |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-05 — placeholdery w przypisaniach nie są zgłaszane

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-02 (R3) |
| Cel | Każda klasa placeholdera z F3 jest rozpoznana |
| Warunki wstępne | Reguła `GENERIC_ASSIGNMENT` |
| Dane | `password = "<wartość>"` dla: pustej, `${DB_PASS}`, `{{ pass }}`, `<haslo>`, oraz wartości zawierających `changeme`, `example`, `placeholder`, `your_`, `twoj`, `dummy`, `xxxx`, `****`, `todo` (różna wielkość liter) |
| Kroki | `scan_text` |
| Oczekiwane | Brak znaleziska `GENERIC_ASSIGNMENT` |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-06 — długość wartości w przypisaniu (BVA 7/8/9)

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01 (R1) |
| Cel | Granica minimalnej długości wartości = 8 znaków; wielkość liter słowa kluczowego bez znaczenia |
| Warunki wstępne | Reguła `GENERIC_ASSIGNMENT` |
| Dane | Wartości losowe (bez placeholderów) o długości 7, 8, 9; słowa kluczowe `password`, `PASSWORD`, `Haslo`, `api_key` |
| Kroki | `scan_text` dla `<słowo> = "<wartość>"` |
| Oczekiwane | 7 → brak; 8 → znalezisko; 9 → znalezisko (niezależnie od wielkości liter słowa kluczowego) |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-07 — maskowanie na granicy 8 znaków

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-03 (R2) |
| Cel | Wynik maskowania nigdy nie zawiera więcej niż 4 pierwszych znaków |
| Warunki wstępne | Moduł `masking.py` |
| Dane | Sekret 7-znakowy, 8-znakowy, klucz AWS (20 znaków), linia nagłówka klucza prywatnego z treścią |
| Kroki | Wywołanie funkcji maskującej |
| Oczekiwane | 7 → `…(7 znaków)`; 8 → 4 znaki + `…(8 znaków)`; AWS → `AKIA…(20 znaków)`; klucz prywatny → tylko nagłówek; wynik nie zawiera `secret[4:]` |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-08 — okno detekcji pliku binarnego (8191 / 8192)

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-05 (R9) |
| Cel | Bajt NUL tylko w pierwszych 8192 bajtach (indeksy 0..8191) oznacza plik binarny |
| Warunki wstępne | `scan_bytes` |
| Dane | Bufor tekstowy z NUL na indeksie 8191; bufor z NUL na indeksie 8192 i fałszywym kluczem dalej |
| Kroki | `scan_bytes` dla obu buforów |
| Oczekiwane | NUL na 8191 → status `SKIPPED_BINARY`; NUL na 8192 → plik skanowany (znalezisko klucza) |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-09 — limit rozmiaru pliku (1 048 576 / 1 048 577 B)

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-04 (R9) |
| Cel | Plik dokładnie 1 MiB jest skanowany, większy pomijany z ostrzeżeniem |
| Warunki wstępne | Domyślny `COMMITSEAL_MAX_FILE_BYTES` |
| Dane | Pliki tekstowe w `tmp_path` o rozmiarze 1 048 576 i 1 048 577 B |
| Kroki | `scan_file` dla obu plików |
| Oczekiwane | 1 048 576 → skanowany; 1 048 577 → `SKIPPED_TOO_LARGE`, widoczny w wyniku jako ostrzeżenie |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-10 — kodowania: CRLF, BOM, cp1250

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-08 (R12) |
| Cel | Nietypowe kodowanie nie przerywa skanu, numery linii i kolumn są poprawne |
| Warunki wstępne | `scan_bytes` |
| Dane | (a) UTF-8 z BOM, klucz w linii 1 kolumnie 5; (b) CRLF, klucz w linii 3; (c) cp1250 z tekstem „zażółć gęślą jaźń” i kluczem w linii 2 |
| Kroki | `scan_bytes` dla każdego bufora |
| Oczekiwane | Brak wyjątku; (a) linia 1, kolumna 5 (BOM nie przesuwa kolumny); (b) linia 3; (c) linia 2 |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-11 — tablica decyzyjna polityki (TD1..TD7)

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-02 (R3), F6 |
| Cel | Każda reguła decyzyjna F6 daje oczekiwany werdykt |
| Warunki wstępne | Moduł `policy.py` |
| Dane | 7 kombinacji (typ reguły, baseline, znacznik, `--strict`) z tabeli F6 |
| Kroki | Wywołanie funkcji decyzyjnej dla każdej kombinacji |
| Oczekiwane | TD1 BLOCK, TD2 BLOCK (z komunikatem o baseline), TD3 IGNORE, TD4 WARN, TD5 BLOCK, TD6 IGNORE, TD7 IGNORE |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-12 — baseline: wymagane uzasadnienie, brak sekretu w pliku

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-03 (R10) |
| Cel | Wyjątek wymaga uzasadnienia; plik baseline nie przechowuje sekretu |
| Warunki wstępne | Znalezisko z fałszywym kluczem, `added` wstrzyknięte (stała data) |
| Dane | `baseline accept <fp>` bez `--reason`; z `--reason "klucz testowy"`; nieznany fingerprint |
| Kroki | 1. Accept bez uzasadnienia. 2. Accept z uzasadnieniem. 3. Accept nieznanego fingerprintu. 4. Odczyt pliku `.commitseal-baseline.json` |
| Oczekiwane | 1 → kod 2; 2 → wpis dodany (fingerprint 16 hex, `rule_id`, `path`, `reason`, `added`); 3 → kod 2; plik nie zawiera sekretu ani `secret[4:]` |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-13 — przejścia stanów znaleziska (ST1..ST6)

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-03 (R10), F7 |
| Cel | Każde przejście z tabeli F7 działa zgodnie ze specyfikacją |
| Warunki wstępne | Baseline w `tmp_path`, stała data `added` |
| Dane | Sekwencje zdarzeń z tabeli ST1..ST6 (sekcja 5.3 README) |
| Kroki | Odtworzenie stanu początkowego → zdarzenie → skan / `baseline audit` |
| Oczekiwane | Stany końcowe zgodne z tabelą; ST4/ST5 — wpis widoczny w `audit` jako NIEAKTUALNY; ST6 — ten sam fingerprint → ZAAKCEPTOWANE |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-14 — fail-closed: wyjątek wewnętrzny daje kod 2

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-05 (R6) |
| Cel | Nieobsłużony wyjątek nie przepuszcza commita |
| Warunki wstępne | `monkeypatch` funkcji skanującej, by rzucała `RuntimeError` |
| Dane | Dowolny plik |
| Kroki | Uruchomienie `cli.main(["scan", <plik>])` |
| Oczekiwane | Kod wyjścia 2, czytelny komunikat na stderr, brak tracebacku z danymi pliku |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-15 — niepoprawna konfiguracja środowiskowa

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-05 (R6), F10 |
| Cel | Zła konfiguracja nie jest cicho zastępowana wartością domyślną |
| Warunki wstępne | `monkeypatch.setenv` |
| Dane | `COMMITSEAL_ENTROPY_THRESHOLD=abc`, `=-1`, `=4.5`; `COMMITSEAL_MAX_FILE_BYTES=abc` |
| Kroki | Uruchomienie `scan` dla pliku z tokenem o entropii między 4.0 a 4.5 |
| Oczekiwane | `abc` / `-1` → kod 2 z komunikatem; `4.5` → token nie jest zgłaszany (przy domyślnym 4.0 byłby) |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-16 — format komunikatu znaleziska

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-06 (R3) |
| Cel | Komunikat pozwala naprawić problem bez dokumentacji |
| Warunki wstępne | Plik z fałszywym kluczem AWS w linii 2, kolumnie 7 |
| Dane | jw.; format `text` i `json` |
| Kroki | `scan <plik>` w obu formatach |
| Oczekiwane | text: `ścieżka:2:7  [AWS_ACCESS_KEY]  AKIA…(20 znaków)  → <instrukcja>`; json: klucze `path, line, column, rule_id, severity, verdict, masked, fingerprint` + `summary`; brak `key[4:]` |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-17 — indeks vs working tree

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01 (R4) |
| Cel | Skanowana jest treść z indeksu, nie z dysku |
| Warunki wstępne | Repozytorium Git w `tmp_path`; `git` dostępny (inaczej test pominięty) |
| Dane | (a) czysta wersja staged, klucz dopisany tylko na dysku; (b) wersja z kluczem staged, klucz usunięty z dysku |
| Kroki | `git add` → modyfikacja pliku na dysku → `scan --staged` |
| Oczekiwane | (a) kod 0; (b) kod 1 |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-18 — E2E: hook blokuje prawdziwy `git commit`

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-01, REQ-05 (R4, R6) |
| Cel | Cały łańcuch hook → skan → kod wyjścia działa w prawdziwym gicie |
| Warunki wstępne | Repozytorium w `tmp_path`, `install-hook` wykonany |
| Dane | Plik z fałszywym kluczem AWS; osobno plik czysty |
| Kroki | 1. `git add` pliku z kluczem, `git commit`. 2. `git log`. 3. Powtórzenie z czystym plikiem |
| Oczekiwane | 1 → commit odrzucony (niezerowy kod); 2 → brak nowego commita; 3 → commit przechodzi |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-19 — własność: maskowanie nigdy nie ujawnia ogona sekretu

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-03 (R2) |
| Cel | Dla dowolnego ciągu wynik maskowania nie zawiera `s[4:]` |
| Warunki wstępne | Hypothesis, `max_examples ≥ 500` |
| Dane | Losowe ciągi tekstowe (strategia `text()` z ograniczeniem długości) |
| Kroki | Wywołanie maskowania dla każdego wygenerowanego przykładu |
| Oczekiwane | Dla `len(s) > 4`: `s[4:]` nie występuje w wyniku; długość w wyniku = `len(s)` |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-20 — wydajność: patologiczna linia bez zamknięcia cudzysłowu

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-04 (R5) |
| Cel | Brak ReDoS / zawieszenia na złośliwym wejściu |
| Warunki wstępne | Marker `perf` (poza CI) |
| Dane | `password = "` + 200 000 × `a` bez zamykającego cudzysłowu; osobno linia 200 000 losowych znaków |
| Kroki | Pomiar czasu `scan_text` (`time.perf_counter`) |
| Oczekiwane | Każdy przypadek ≤ 1 s |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |

## TC-21 — brak gita: runner rzuca `FileNotFoundError`

| Pole | Wartość |
|---|---|
| Wymaganie | REQ-05 (R6) |
| Cel | Brak programu `git` blokuje commit z czytelnym komunikatem |
| Warunki wstępne | Wstrzyknięty `Mock` runnera z `side_effect=FileNotFoundError` |
| Dane | — |
| Kroki | `scan --staged` z podmienionym runnerem |
| Oczekiwane | Kod 2, komunikat zawiera „nie znaleziono git” |
| Rzeczywiste | do uzupełnienia |
| Status | do uzupełnienia |
