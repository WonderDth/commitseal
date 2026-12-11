# Plan testów (pełny)

> Część raportu CommitSeal przeniesiona z `README.md` w ETAPIE 8 (README ma być krótki). Dokumentacja planistyczna — powstała **przed implementacją** (commit `776f372`); wyniki: [wyniki.md](wyniki.md), śledzalność z wynikami: [sledzalnosc.md](sledzalnosc.md).
> Powrót: [README.md](../README.md).

Podejście **oparte na ryzyku**: najwięcej testów tam, gdzie score ryzyka jest najwyższy (sekcja 4.3).
Szczegółowe przypadki testowe: [`przypadki_testowe.md`](przypadki_testowe.md).

## 5.1 Zakres

| W zakresie | Poza zakresem | Dlaczego poza zakresem? |
|---|---|---|
| Reguły F1, entropia F2, wykluczenia F3 | Skan **historii** Gita (R7) | Inny problem (przepisywanie historii, rotacja kluczy); narzędzie chroni nowe zmiany |
| Obsługa plików F4 (binarne, rozmiar, kodowania) | **Weryfikacja kluczy online** u dostawcy | Wymaga sieci i prawdziwych kluczy; nie da się testować deterministycznie |
| Maskowanie F5, polityka F6, baseline F7 | **Windows** | Brak środowiska testowego; zakres zespołu to macOS / Linux |
| Integracja z Git F8 (indeks, hook), CLI F9, konfiguracja F10 | Hook po stronie serwera, integracje z platformami (SARIF itp.) | Ograniczony czas (R13); opisane jako usprawnienia |
| Niefunkcjonalne: poufność, odporność, wydajność, utrzymywalność | Badania z prawdziwymi użytkownikami (walidacja) | Projekt weryfikuje zgodność ze specyfikacją; walidacja wymagałaby badań z zespołem |

## 5.2 Poziomy testów

| Poziom | Co testujemy | Narzędzia | Katalog | Ryzyka |
|---|---|---|---|---|
| Unit | Funkcje czyste: reguły, entropia, wykluczenia, maskowanie, skaner, polityka, baseline, konfiguracja | `pytest`, `parametrize`, AAA | `tests/unit/` | R1, R2, R3, R9, R10, R12 |
| Integration | Współpraca z **prawdziwym gitem** w `tmp_path`: indeks vs working tree, nazwy plików, pliki usunięte | `pytest`, marker `integration`, pominięcie gdy brak `git` | `tests/integration/` | R4 |
| System | CLI jako całość: kody wyjścia 0/1/2, format komunikatu, JSON, zmienne środowiskowe | `pytest`, `monkeypatch`, `Mock` | `tests/unit/test_cli.py` | R2, R6 |
| E2E | `install-hook` + prawdziwy `git commit` z sekretem i bez | `pytest` + `git` w `tmp_path` | `tests/integration/` | R4, R6 |
| Niefunkcjonalne | Własności (Hypothesis), wydajność / ReDoS, korpus ewaluacyjny, mutacje, analiza statyczna | `hypothesis`, marker `perf`, skrypty | `tests/property/`, `tests/perf/`, `scripts/` | R1, R2, R3, R5, R6 |

## 5.3 Techniki projektowania testów (konkretne wartości)

**Klasy równoważności (EP)**

| Obszar | Klasy poprawne (zgłaszane) | Klasy niepoprawne / wykluczone (niezgłaszane) |
|---|---|---|
| Reguły DOSTAWCA | Poprawny przykład każdej z 5 reguł | Za krótki; małe litery tam, gdzie wymagane duże; osadzony w dłuższym słowie |
| `GENERIC_ASSIGNMENT` | Słowo kluczowe w dowolnej wielkości liter (`PASSWORD`, `Haslo`), wartość ≥ 8 znaków | Placeholdery: pusta wartość, `${...}`, `{{...}}`, `<...>`, zawierające `changeme`, `example`, `placeholder`, `your_`, `twoj`, `dummy`, `xxxx`, `****`, `todo` |
| `HIGH_ENTROPY` | Losowy token ≥ 20 znaków o entropii ≥ 4.0 | Git SHA (40 hex), sha256 (64 hex), UUID, `sha512-…`, linia z `data:image/png;base64,` |
| Pliki | Tekst UTF-8, UTF-8 z BOM, CRLF, cp1250 z polskimi znakami | Binarny (NUL), > 1 MiB, pusty |
| Konfiguracja | `COMMITSEAL_ENTROPY_THRESHOLD=4.5` | `abc`, `-1` → kod 2 |

**Wartości brzegowe (BVA)**

| Parametr | Granica | Wartości testowe → oczekiwane |
|---|---|---|
| Entropia: próg 4.0 (przy długości 30) | 4.0 | 3.99 → F; 4.00 → T; 4.01 → T |
| Entropia: min. długość 20 (przy entropii 4.5) | 20 | 19 → F; 20 → T; 21 → T |
| Entropia — przykład rzeczywisty | 4.0 | 15 różnych znaków po równo (≈ 3.907) → nie zgłasza; 16 różnych ×2 → 4.0 → zgłasza |
| Długość wartości `GENERIC_ASSIGNMENT` | 8 | 7 → nie; 8 → tak; 9 → tak |
| Długość klucza dostawcy | dokładna długość z regexu | o 1 za krótki → nie; poprawny → tak; o 1 za długi → zgodnie z `\b` (opisane w teście) |
| Maskowanie | 8 | 7 znaków → `…(7 znaków)`; 8 znaków → 4 znaki + `…(8 znaków)` |
| Okno detekcji binarnej | indeks 8191 / 8192 | NUL na 8191 → `SKIPPED_BINARY`; NUL na 8192 → skanowany |
| Limit rozmiaru | 1 048 576 B | 1 048 576 → skanowany; 1 048 577 → `SKIPPED_TOO_LARGE` |

**Tablica decyzyjna (F6)** — 7 reguł decyzyjnych = 7 przypadków `TD1`..`TD7` w jednym teście sparametryzowanym
(warunki: typ reguły, baseline, znacznik inline, `--strict`). Tablica ujawniła lukę w specyfikacji
(klucz prywatny w `tests/fixtures/`) — decyzja: BLOCK jak każdy inny, fixtury generowane w runtime.

**Przejścia stanów (F7)** — każde przejście z tabeli F7 = przypadek `ST1`..`ST6`, plus przejścia niedozwolone
(np. `baseline accept` dla nieznanego fingerprintu → kod 2, stan bez zmian). Data `added` wstrzykiwana (determinizm).

| ID | Stan początkowy | Zdarzenie | Oczekiwany stan końcowy |
|---|---|---|---|
| ST1 | NOWE | `baseline accept` z uzasadnieniem | ZAAKCEPTOWANE |
| ST2 | NOWE | `baseline accept` bez uzasadnienia | NOWE (odmowa, kod 2) |
| ST3 | NOWE | sekret usunięty z kodu | brak znaleziska |
| ST4 | ZAAKCEPTOWANE | sekret usunięty z kodu | NIEAKTUALNE (widoczne w `audit`) |
| ST5 | ZAAKCEPTOWANE | wartość sekretu zmieniona | stary wpis NIEAKTUALNE + nowe znalezisko NOWE |
| ST6 | NIEAKTUALNE | ten sam sekret wraca | ZAAKCEPTOWANE (ten sam fingerprint) — decyzja do dyskusji |

## 5.4 Testy niefunkcjonalne

| Rodzaj | Co | Kryterium | REQ |
|---|---|---|---|
| Testy własności (Hypothesis) | `scan_text` / `scan_bytes` dla dowolnych danych nie rzucają wyjątku; maskowanie nie ujawnia `s[4:]`; pełne wyjście text/JSON nie zawiera `key[4:]`; `0 ≤ H(s) ≤ log2(liczba różnych znaków)` | ≥ 1000 przykładów fuzzingu, ≥ 500 maskowania | REQ-03, REQ-05 |
| Wydajność / ReDoS | Linia 200 000 znaków; patologiczna linia `password = "` + 200 000 × `a` bez zamknięcia | ≤ 1 s każda | REQ-04 |
| Benchmark | 2000 plików / ~10 MB, 5 przebiegów | mediana ≤ 5 s | REQ-04 |
| Korpus ewaluacyjny | ≥ 300 pozytywnych, ≥ 800 negatywnych w ≥ 8 kategoriach, seed 2026 | recall / FPR wg sekcji 3 | REQ-01, REQ-02 |
| Testy mutacyjne | ≥ 10 ręcznych mutantów (np. `>=`→`>`, kod 2→0, okno 8192→8191) | mutation score ≥ 80% | REQ-07 |
| Analiza statyczna | Ruff (E, F, B, C901 ≤ 10), Bandit (SAST) | 0 błędów Ruff; brak `shell=True` | REQ-07 |

**Mock vs monkeypatch:** `Mock` dla wstrzykiwanego runnera gita (np. rzuca `FileNotFoundError` → kod 2);
`monkeypatch` dla zmiennych środowiskowych i podmiany funkcji skanującej (wyjątek wewnętrzny → kod 2).
**Dlaczego?** Wstrzykiwanie zależności pozwala testować błędy, których nie da się łatwo wywołać prawdziwym gitem.

## 5.5 Dane testowe i środowisko

| Element | Ustalenie | Dlaczego? |
|---|---|---|
| Fałszywe sekrety | Generowane w runtime w `tests/helpers/fake_secrets.py` (prefiks + losowe znaki, `random.Random(seed)`); **zero dosłownych sekretów w repo** | GitHub push protection nie zablokuje pushu; dogfooding `scan .` = 0 (R11) |
| Determinizm | Stałe seedy (korpus: 2026), wstrzykiwana data w baseline | Powtarzalne wyniki; brak testów flaky |
| Repozytoria Git | Tymczasowe w `tmp_path` (`git init`, lokalne `user.name/email`) | Izolacja od repozytorium projektu i konfiguracji użytkownika |
| Środowisko lokalne | macOS, Python 3.12 w `.venv` | Środowisko autora |
| CI | GitHub Actions, plik `.github/workflows/tests.yml`, wyzwalany `on: [push, pull_request]`: checkout → setup-python → `requirements.txt` + `requirements-optional.txt` → kroki jakości; `ubuntu-latest` (3.11, 3.12), `macos-latest` (3.12) | REQ-08; testy `perf` poza CI — współdzielone runnery dają niestabilne czasy (flaky) |

## 5.6 Kryteria wejścia i wyjścia

| | Kryteria |
|---|---|
| **ENTRY** | Specyfikacja F1–F10 i wymagania REQ-01..08 zatwierdzone (ten dokument); środowisko `.venv` z `requirements.txt`; generator fałszywych sekretów gotowy przed testami reguł |
| **EXIT** | Wszystkie KA REQ-01..08 ocenione (PASS/FAIL z dowodem w `docs/wyniki_surowe/`); `python -m pytest -v -m "not perf"` zielone; brak otwartych defektów krytycznych w dzienniku defektów; ryzyka resztkowe opisane |

## 5.7 Smoke / sanity / regression

| Rodzaj | Zakres | Kiedy |
|---|---|---|
| Smoke | Import pakietu, `python -m commitseal scan` na czystym pliku → 0, na pliku z fałszywym kluczem → 1 | Po każdej większej zmianie |
| Sanity | Testy modułu, którego dotyczyła poprawka (np. tylko `test_masking.py` po zmianie maskowania) | Po poprawce defektu |
| Regression | Pełny `python -m pytest -v -m "not perf"` | Przed każdym commitem i w CI przy każdym pushu |

## 5.8 Raportowanie i decyzja GO / NO-GO

- Wyniki z faktycznie uruchomionych komend → `docs/wyniki_surowe/`; podsumowanie w sekcji 6 (tabela KA → PASS/FAIL).
- Każdy prawdziwy FAIL → wpis w [`dziennik_defektow.md`](dziennik_defektow.md) (ID, test, objaw, przyczyna, poprawka, commit).
- **GO**, gdy spełnione kryteria EXIT, a KA o priorytecie wysokim (REQ-01, 02, 03, 05) mają PASS.
  **NO-GO**, gdy którekolwiek z nich ma FAIL bez akceptowalnego uzasadnienia lub istnieje otwarty defekt krytyczny.
  **Dlaczego?** Cechy o wysokim priorytecie bezpośrednio odpowiadają za ryzyka R1, R2, R3, R6.

## 5.9 Definition of Done (zmiany w kodzie)

Testy napisane (gdzie naturalne — najpierw RED), `python -m pytest -v -m "not perf"` zielone, `ruff check .` = 0 błędów,
brak dosłownych sekretów, mały commit w konwencji Conventional Commits.
