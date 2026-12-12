# Przewodnik po testach CommitSeal

Raport: [README.md](README.md). Przypadki testowe: [docs/przypadki_testowe.md](docs/przypadki_testowe.md).

| Plik | Mechanizm | Co sprawdzamy? |
|---|---|---|
| `tests/unit/test_entropy.py` | parametryzacja, wartości brzegowe | entropia Shannona, próg 4,0 i minimalna długość tokenu |
| `tests/unit/test_rules.py` | parametryzacja, klasy równoważności | 7 reguł: poprawne klucze, za krótkie, za długie, zła wielkość liter, hasła 7/8/9 znaków |
| `tests/unit/test_filters.py` | parametryzacja | wykluczenia (hex, UUID, integrity, data URI), placeholdery, tokeny ze słów |
| `tests/unit/test_masking.py` | wartości brzegowe | maskowanie sekretów 7/8 znaków i klucza prywatnego |
| `tests/unit/test_scanner.py` | fixture `tmp_path` | linie i kolumny, pliki binarne i duże, BOM/CRLF/cp1250, pomijane katalogi |
| `tests/unit/test_policy.py` | tablica decyzyjna | werdykty TD1–TD7 |
| `tests/unit/test_baseline.py` | `pytest.raises`, przejścia stanów | fingerprint, uzasadnienie wyjątku, stany ST1–ST6, brak sekretu w pliku |
| `tests/unit/test_config.py` | `pytest.raises` | poprawne i błędne zmienne środowiskowe |
| `tests/unit/test_cli.py` | Mock, monkeypatch | kody wyjścia 0/1/2, format komunikatu, JSON, brak gita |
| `tests/unit/test_szkielet.py` | smoke | pakiet się importuje |
| `tests/integration/test_git_staged.py` | integracja z prawdziwym gitem | skan indeksu zamiast dysku, nazwy z polskimi znakami |
| `tests/integration/test_e2e_hook.py` | E2E | `install-hook` i prawdziwy `git commit` z hookiem |
| `tests/property/test_properties.py` | Hypothesis | brak wyjątków na losowych danych, maska nie ujawnia sekretu |
| `tests/bdd/test_polityka_bdd.py` + `features/polityka.feature` | BDD (pytest-bdd) | tablica decyzyjna przez prawdziwe CLI |
| `tests/perf/test_perf.py` | marker `perf` | długie i złośliwe linie ≤ 1 s (tylko lokalnie) |

Wszystkie testy mają układ AAA (Arrange / Act / Assert). Fałszywe sekrety generuje `tests/helpers/fake_secrets.py`.

## Komendy

```bash
python -m pytest -q                                   # wszystkie testy
python -m pytest -v -m "not perf"                     # zestaw z CI
python -m pytest -m "not perf" --cov=commitseal --cov-branch
python scripts/ewaluacja_korpusu.py --check
python scripts/mutanty.py
ruff check .
bandit -r commitseal -q
python -m commitseal scan .
```
