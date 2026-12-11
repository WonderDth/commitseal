# Realizacja i wyniki testów (szczegóły)

> Część raportu CommitSeal przeniesiona z `README.md` (README ma być krótki). Wszystkie liczby pochodzą
> z komend uruchomionych w ETAPIE 8 (2026-12-11, Apple M5 Pro, macOS 26.5, Python 3.12.16); surowe
> wyjścia w [`wyniki_surowe/`](wyniki_surowe/). Powrót: [README.md](../README.md).

## Testy per poziom

| Poziom | Pliki | Testy | Wynik | Dowód |
|---|---|---|---|---|
| Unit | `tests/unit/` (11 plików) | 308 | PASS | `pytest_pelny.txt` |
| Integration (prawdziwy git) | `tests/integration/test_git_staged.py` | 9 | PASS | jw. |
| E2E (`install-hook` + `git commit`) | `tests/integration/test_e2e_hook.py` | 8 | PASS | jw. |
| Property (Hypothesis) | `tests/property/` | 6 (2 900 przykładów) | PASS | `hypothesis_statystyki.txt` |
| BDD (pytest-bdd, CLI) | `tests/bdd/` + `features/polityka.feature` | 7 | PASS | `pytest_pelny.txt` |
| **Razem w CI** (`-m "not perf"`) | | **338** | **338 passed** | jw. |
| Perf (tylko lokalnie) | `tests/perf/` | 5 | PASS | `perf.txt` |

Liczby testów zawierają parametryzację (`testy_per_poziom.txt`). Testy integracyjne i E2E
działają w repozytorium w katalogu tymczasowym z odciętą konfiguracją globalną gita.

## Korpus ewaluacyjny — przebieg 1 → przebieg 2 (Quality Improvement)

| Miara | Przebieg 1 | Przebieg 2 | Kontrolny (seed 2027) | Kryterium |
|---|---|---|---|---|
| TP / FP / FN / TN | 287 / 97 / 13 / 903 | 287 / 0 / 13 / 1000 | 289 / 0 / 11 / 1000 | — |
| Recall DOSTAWCA | 100,00% | 100,00% | 100,00% | = 100% |
| Recall całkowity | 95,67% | 95,67% | 96,33% | ≥ 95% |
| Precision | 74,74% | 100,00% | 100,00% | — (zależy od proporcji klas) |
| FPR | **9,70% (FAIL)** | **0,00%** | 0,00% | ≤ 2% |

Korpus: 300 pozytywnych (5 reguł DOSTAWCA × 40, 50 haseł w przypisaniach, 50 tokenów
wysokiej entropii) i 1000 negatywnych (10 kategorii × 100), seed 2026. Generator zacommitowano
**przed** pierwszym przebiegiem (`2ba9a73`), przebieg 1 — przed poprawkami (`516a842`).

| Kategoria negatywna | FP przebieg 1 | FP przebieg 2 | Przyczyna → poprawka |
|---|---|---|---|
| uuid | 45 | 0 | UUID sklejony z `=`/`/` w jeden token → D-02 |
| url | 30 | 0 | segmenty słów → D-03 |
| identyfikatory | 15 | 0 | camelCase/SNAKE z wielu słów → D-03 |
| sciezki_plikow | 7 | 0 | jw. → D-03 |
| git_sha, sha256, integrity_sri, data_uri_base64, placeholdery, polski_tekst | 0 | 0 | wykluczenia F3 działały od początku |

| Kategoria pozytywna | Wykryte | Uwagi |
|---|---|---|
| AWS, GitHub, Slack, Stripe, klucz prywatny | 5 × 40/40 | 100% |
| Tokeny wysokiej entropii | 50/50 | |
| Hasła w przypisaniach | 37/50 (74%) | FN: `DB_PASSWORD="…"`, `db_password = "…"`, `SMTP_PASSWORD: "…"`, `"password": "…"` — wzorzec F1 (`\b` po `_`, cudzysłów przed `:`) |

**Koszt poprawki D-03** (`koszt_filtra_slow.txt`, 10 000 losowych tokenów na komórkę): ukrywa
0,00–0,16% tokenów base64 / alfanumerycznych mieszanych, ale **16–19%** tokenów z samych małych
(lub samych wielkich) liter i cyfr. **Ostrzeżenie:** poprawki wyprowadzono z korpusu przebiegu 1, więc
FPR 0% jest częściowo przeuczony; korpus kontrolny (seed 2027) ma te same szablony linii.

## Wydajność

| Pomiar | Wynik | Kryterium | Dowód |
|---|---|---|---|
| CLI: 2000 plików / 10,24 MB, 5 przebiegów | mediana **1,253 s**, max 1,262 s | ≤ 5 s | `benchmark.txt` |
| Linia 200 000 losowych znaków | 0,11 s | ≤ 1 s | `perf.txt` |
| `password = "` + 200 000 × `a` (ReDoS) | 0,03 s | ≤ 1 s | jw. |
| Jeden token 200 000 znaków | 0,13 s | ≤ 1 s | jw. |

## Analiza statyczna, pokrycie, mutacje

| Narzędzie | Wynik | Dowód |
|---|---|---|
| Ruff (E, F, B, C901 ≤ 10) | 0 błędów | `ruff.txt` |
| Bandit (SAST) | 0 problemów; 3 przejrzane `nosec` (`subprocess` z listą argumentów) | `bandit.txt` |
| Pokrycie gałęzi | **97%** (579 instrukcji, 120 gałęzi); nieobjęty `__main__.py` (uruchamiany w podprocesie) | `pokrycie.txt` |
| Mutanty — przebieg 1 | 20/22 = 90,9% (ocalały M16, M17) | `mutanty_przebieg1.md` |
| Mutanty — przebieg 2 / końcowy | **22/22 = 100%** | `mutanty_przebieg2.md`, `mutanty_finalny.md` |
| Dogfooding (`scan .` na czystym klonie) | BLOCK 0, WARN 7, IGNORE 6 → kod 0 | `dogfooding.txt` |

WARN 7 to fałszywe alarmy `HIGH_ENTROPY` na identyfikatorach parametryzacji pytest (np.
`TD2-DOSTAWCA-nie-tak-nie-BLOCK-1`) w surowych logach `wyniki_surowe/` — przykład ryzyka R3 poza korpusem. <!-- commitseal:ignore -->

Ocalałe mutanty z przebiegu 1 nie były równoważne — brakowało testów:
M16 (`\bdata:` → `data:`; rozróżnia wejście `userdata:text/plain,<token>`) i M17 (blok PEM nie
kończy się na stopce; linia z samym tokenem po stopce byłaby pominięta). Dopisano 2 testy.

## Dziennik defektów — streszczenie

| ID | Wykryte przez | Skutek | Status |
|---|---|---|---|
| D-01 | test jednostkowy (ETAP 2) | blok PEM raportowany 4× (treść jako `HIGH_ENTROPY`) | naprawiony `f6bd970` |
| D-02 | korpus, przebieg 1 | UUID osadzony w tokenie → 45 FP | naprawiony `4ec1210` |
| D-03 | korpus, przebieg 1 | tokeny ze słów → 52 FP (luka F3) | naprawiony `5ca9d46` (koszt FN opisany) |
| D-04 | przebieg kontrolny `mutanty.py` | narzędzie testowe nie kopiowało `features/` | naprawiony `519ebcf` |

Pełny dziennik: [dziennik_defektow.md](dziennik_defektow.md). Otwartych defektów: **0**.
