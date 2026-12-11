# Specyfikacja funkcjonalna i interfejs CLI

> Część raportu CommitSeal przeniesiona z `README.md` w ETAPIE 8 (README ma być krótki). Treść powstała w ETAPACH 1–4.
> Powrót: [README.md](../README.md).

## Zakres funkcjonalny (skrót specyfikacji)

| ID | Funkcja | Najważniejsza decyzja | Dlaczego? |
|---|---|---|---|
| F1 | Reguły: 5 typu DOSTAWCA (AWS, GitHub, Slack, Stripe live, klucz prywatny) + 2 GENERYCZNE (przypisanie hasła, wysoka entropia) | Wszystkie w jednym module `rules.py`, wzorce liniowe | Jedno źródło prawdy = łatwe dodanie reguły; brak zagnieżdżonych kwantyfikatorów = brak ReDoS |
| F2 | Entropia Shannona | Próg 4.0 bit/znak, min. 20 znaków, porównanie po `round(·, 6)` | Porównania float na granicy są niestabilne |
| F3 | Wykluczenia | Hex, UUID, `sha512-…`, `data:` URI, placeholdery nie są zgłaszane | Bez nich setki alarmów na hashach → hook wyłączany (R3) |
| F4 | Pliki | Binarne (NUL w 8192 B) i > 1 MiB pomijane **z ostrzeżeniem**; UTF-8 `errors="replace"` | Wydajność i odporność; brak cichego pomijania |
| F5 | Maskowanie | Maks. 4 pierwsze znaki + długość; dla klucza prywatnego sam nagłówek | Narzędzie nie może samo być źródłem wycieku (R2) |
| F6 | Polityka | DOSTAWCA → BLOCK, GENERYCZNE → WARN (BLOCK z `--strict`) | Wysoka precyzja reguł dostawców vs niska precyzja reguł generycznych |
| F7 | Baseline | Zapisujemy tylko fingerprint (SHA-256, 16 hex) i wymagane uzasadnienie | Wyjątek musi być świadomy i nie może przechowywać sekretu (R10) |
| F8 | Git | Treść z indeksu, `subprocess` bez `shell=True`, runner wstrzykiwany | Index ≠ working tree (R4); SAST; testowalność (Mock) |
| F9 | CLI | Kody 0 / 1 / 2, **fail-closed** | Awaria nie może przepuścić commita (R6) |
| F10 | Konfiguracja | Zła wartość zmiennej środowiskowej → kod 2 | Ciche użycie wartości domyślnej ukrywałoby błąd |

## Kody wyjścia

| Kod | Znaczenie | Efekt w hooku |
|---|---|---|
| 0 | Brak znalezisk lub tylko WARN | Commit przechodzi |
| 1 | Co najmniej jedno BLOCK | Commit zablokowany |
| 2 | Błąd narzędzia (brak gita, zła konfiguracja, nieobsłużony wyjątek) | Commit zablokowany (fail-closed) |

## Interfejs CLI

| Komenda | Działanie | Kod wyjścia |
|---|---|---|
| `python -m commitseal scan [ŚCIEŻKI...] [--strict] [--format text\|json]` | Skan plików/katalogów (domyślnie `.`) | 0 / 1 / 2 |
| `python -m commitseal scan --staged` | Skan treści z indeksu Git (hook) | 0 / 1 / 2 |
| `python -m commitseal baseline accept <fingerprint> --reason "…" [ŚCIEŻKI...]` | Akceptuje znalezisko z bieżącego skanu | 0; brak uzasadnienia / nieznany fingerprint → 2 |
| `python -m commitseal baseline audit [ŚCIEŻKI...]` | Wypisuje wpisy NIEAKTUALNE | 0 (raport informacyjny) |
| `python -m commitseal install-hook [--force]` | Tworzy `.git/hooks/pre-commit` (chmod +x) | 0; hook istnieje bez `--force` / brak repo → 2 |

**Hook `pre-commit`** (`install-hook`) to skrypt `#!/bin/sh` z jedną komendą `python3 -m commitseal scan --staged`.
Wymaga, by `python3` w `PATH` podczas commita był Pythonem 3.11+ z dostępnym pakietem `commitseal`
(np. aktywne `.venv` z `pip install -e .`). Jeśli tak nie jest (np. systemowy Python 3.9 na macOS),
interpreter kończy się błędem → kod ≠ 0 → **commit zablokowany** (fail-closed, nie fail-open).
Istniejący hook nie jest nadpisywany bez `--force`; katalog hooków ustalany przez
`git rev-parse --git-path hooks` (działa też dla worktree i `core.hooksPath`).

Decyzje doprecyzowane podczas implementacji:

| Decyzja | Dlaczego? |
|---|---|
| `severity` w JSON: `HIGH` dla reguł DOSTAWCA, `MEDIUM` dla GENERYCZNYCH; `verdict` = wynik polityki | Waga reguły ≠ decyzja (np. znany klucz w baseline: `HIGH` + `IGNORE`) |
| Wyjątek wewnętrzny: wypisywany jest tylko typ wyjątku, bez jego treści | Treść wyjątku mogłaby zawierać fragment pliku z sekretem (REQ-03) |
| Zepsuty plik baseline → kod 2 (nie „pusty baseline”) | Fail-closed — cichy reset wyjątków zmieniłby wynik bez wiedzy użytkownika |
| `COMMITSEAL_ENTROPY_THRESHOLD` musi być skończoną liczbą > 0; `COMMITSEAL_MAX_FILE_BYTES` — liczbą całkowitą > 0 | Próg 0 lub limit 0 B nie mają sensu; błąd jest jawny (F10) |
| `baseline accept` szuka fingerprintu w bieżącym skanie podanych ścieżek | Nie da się zaakceptować sekretu, którego nie ma (przejście niedozwolone) |
