# Przewodnik po testach CommitSeal

Krótka mapa: gdzie jest który test, jakiego mechanizmu używa i co sprawdza. Raport: [README.md](README.md).

## Gdzie co jest?

| Katalog | Poziom | Uruchamiane w CI? |
|---|---|---|
| `tests/unit/` | testy jednostkowe i systemowe CLI (w procesie) | tak |
| `tests/integration/` | integracja z prawdziwym gitem i E2E (`git commit` z hookiem) | tak (pomijane, gdy brak `git`) |
| `tests/property/` | testy własności (Hypothesis) | tak |
| `tests/bdd/` + `features/` | BDD (pytest-bdd), tablica decyzyjna F6 | tak (pomijane, gdy brak `pytest-bdd`) |
| `tests/perf/` | wydajność i ReDoS (marker `perf`) | **nie** — niestabilne czasy runnerów |
| `tests/helpers/fake_secrets.py` | generator FAŁSZYWYCH sekretów (seed) | — |
| `tests/conftest.py`, `tests/integration/conftest.py` | fixtury: `rng`, repo git w `tmp_path`, `run_cli`, `hook_env` | — |

Wszystkie testy stosują wzorzec **AAA** (komentarze `# Arrange / # Act / # Assert`).

## Pliki testów

| Plik | Mechanizm | Co sprawdzamy? |
|---|---|---|
| `tests/unit/test_entropy.py` | parametryzacja, BVA | entropia Shannona; próg 3,99/4,00/4,01 i długość 19/20/21; zaokrąglanie float |
| `tests/unit/test_rules.py` | parametryzacja, EP, BVA | 7 reguł; warianty prefiksów; za krótki / za długi / zła wielkość liter / osadzony; hasła 7/8/9 znaków; brak zagnieżdżonych kwantyfikatorów (ReDoS) |
| `tests/unit/test_filters.py` | parametryzacja, EP, BVA | wykluczenia (hex, UUID, integrity, data URI), placeholdery, UUID osadzony w tokenie (D-02), tokeny ze słów (D-03), testy zabijające mutanta M16 |
| `tests/unit/test_masking.py` | parametryzacja, BVA | maska 7/8 znaków, `AKIA…(20 znaków)`, nagłówek klucza prywatnego |
| `tests/unit/test_scanner.py` | parametryzacja, fixture `tmp_path`, BVA | numer linii/kolumny, NUL 8191/8192, rozmiar 1 048 576/1 048 577 B, BOM/CRLF/cp1250, pomijane katalogi, blok PEM (D-01, mutant M17), `repr` bez sekretu |
| `tests/unit/test_policy.py` | parametryzacja (TD1–TD7), tablica decyzyjna | werdykty BLOCK/WARN/IGNORE, kompletność tablicy (16 kombinacji), instrukcje naprawy |
| `tests/unit/test_baseline.py` | `pytest.raises`, przejścia stanów (ST1–ST6), fixture `tmp_path` | fingerprint, wymagane uzasadnienie, plik baseline bez sekretu, zepsuty baseline → błąd |
| `tests/unit/test_config.py` | parametryzacja, `pytest.raises` | zmienne środowiskowe: poprawne i błędne wartości (`abc`, `-1`, `0`, `nan`) |
| `tests/unit/test_cli.py` | **monkeypatch** (`setenv`, podmiana `scan_paths`), **Mock** (runner gita), `subprocess` | kody wyjścia 0/1/2, format komunikatu, JSON, brak gita, baseline przez CLI, `python -m commitseal` |
| `tests/unit/test_szkielet.py` | smoke | pakiet się importuje |
| `tests/integration/test_git_staged.py` | **integracja z git**, fixture `git_repo` | indeks vs working tree (R4), usunięte pliki, nazwa `zażółć gęślą.txt`, pliki binarne, brak repozytorium |
| `tests/integration/test_e2e_hook.py` | **E2E**, fixture `hook_env` | `install-hook` (`--force`, odmowa), prawdziwy `git commit` z kluczem odrzucony, czysty przechodzi, fail-closed |
| `tests/property/test_properties.py` | **Hypothesis** (2 900 przykładów) | `scan_text`/`scan_bytes` nie rzucają wyjątków; maska nie ujawnia ogona sekretu; pełne wyjście CLI bez sekretu; granice entropii |
| `tests/bdd/test_polityka_bdd.py` | **BDD** (`Scenario Outline` + `Examples`) | tablica decyzyjna F6 przez prawdziwe CLI (osobny proces) |
| `tests/perf/test_perf.py` | marker `perf`, mediana z 3 pomiarów | linia 200 000 znaków ≤ 1 s, patologiczne wejścia ReDoS |

**Mock vs monkeypatch:** `Mock` zastępuje wstrzykiwany runner gita (np. `side_effect=FileNotFoundError`);
`monkeypatch` zmienia środowisko (`setenv`) i podmienia funkcję modułu (wyjątek wewnętrzny → kod 2).

## Komendy

```bash
python -m pytest -v -m "not perf"                                        # pełna regresja (jak w CI)
python -m pytest -v -m perf                                              # wydajność — tylko lokalnie
python -m pytest -v tests/integration                                    # tylko integracja/E2E z gitem
python -m pytest -v tests/property --hypothesis-show-statistics          # statystyki Hypothesis
python -m pytest -m "not perf" --cov=commitseal --cov-branch --cov-report=term-missing
python scripts/ewaluacja_korpusu.py --check                              # REQ-01/REQ-02 (kod 1 = FAIL)
python scripts/benchmark.py                                              # REQ-04
python scripts/mutanty.py                                                # testowanie mutacyjne
ruff check .
bandit -r commitseal -q
python -m commitseal scan .                                              # dogfooding
```
