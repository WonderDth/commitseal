# Przewodnik po testach CommitSeal

Raport jest w [README.md](README.md), a opis przypadków testowych w [docs/przypadki_testowe.md](docs/przypadki_testowe.md).

| Plik | Mechanizm | Co sprawdzamy? |
|---|---|---|
| `tests/unit/test_entropy.py` | parametryzacja, wartości brzegowe | entropia Shannona, próg 3,99 / 4,00 / 4,01 i długość 19 / 20 / 21 |
| `tests/unit/test_rules.py` | parametryzacja, klasy równoważności | klucze dostawców (poprawne, za krótkie, za długie, zła wielkość liter), hasła 7 / 8 / 9 znaków |
| `tests/unit/test_filters.py` | parametryzacja | wykluczenia (hex, UUID, integrity, data URI), placeholdery, tokeny ze słów |
| `tests/unit/test_masking.py` | wartości brzegowe | maskowanie sekretów 7 / 8 znaków i klucza prywatnego |
| `tests/unit/test_scanner.py` | fixture `tmp_path` | pozycje znalezisk, NUL 8191 / 8192, rozmiar 1 048 576 / 1 048 577 B, BOM/CRLF/cp1250, blok PEM |
| `tests/unit/test_policy.py` | tablica decyzyjna | werdykty TD1-TD7 i kompletność tablicy |
| `tests/unit/test_baseline.py` | `pytest.raises`, przejścia stanów | uzasadnienie wyjątku, brak sekretu w pliku, stany ST1-ST6 |
| `tests/unit/test_config.py` | `pytest.raises` | błędne zmienne środowiskowe kończą się błędem |
| `tests/unit/test_cli.py` | Mock, monkeypatch | kody wyjścia 0/1/2, format komunikatu, JSON, brak gita, baseline przez CLI |
| `tests/integration/test_git_staged.py` | integracja z prawdziwym gitem | skan indeksu zamiast dysku, usunięte pliki, polskie znaki w nazwach |
| `tests/integration/test_e2e_hook.py` | E2E | `install-hook` i prawdziwy `git commit` z hookiem |
| `tests/property/test_properties.py` | Hypothesis | brak wyjątków na losowych bajtach, maska i wyjście CLI nie ujawniają sekretu |
| `tests/bdd/test_polityka_bdd.py` + `features/polityka.feature` | BDD (pytest-bdd) | tablica decyzyjna przez prawdziwe CLI |
| `tests/perf/test_perf.py` | marker `perf` | linia 200 000 znaków ≤ 1 s (tylko lokalnie) |

Testy mają układ AAA (Arrange / Act / Assert). Fałszywe sekrety generuje `tests/helpers/fake_secrets.py`.

## Komendy

```bash
python -m pytest -q                                   # wszystkie testy
python -m pytest -v -m "not perf"                     # zestaw z CI
python -m pytest -m "not perf" --cov=commitseal --cov-branch
python scripts/ewaluacja_korpusu.py --check
ruff check .
bandit -r commitseal -q
python -m commitseal scan .
```
