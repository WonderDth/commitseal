# CommitSeal — zarządzanie jakością narzędzia blokującego wycieki sekretów

> Projekt zaliczeniowy — **Zarządzanie jakością**, Uniwersytet Łódzki, WFiIS, semestr zimowy 2026/2027.
> **Dokumentacja planistyczna powstała przed implementacją (patrz historia commitów: `cf5f29a`, `776f372`).**
> Szczegóły w [`docs/`](docs/), przewodnik po testach: [TESTY_PRZEWODNIK_PL.md](TESTY_PRZEWODNIK_PL.md).

## Streszczenie

CommitSeal to narzędzie CLI w Pythonie, które blokuje `git commit`, gdy w zmienianych plikach jest sekret
(klucz API, token, klucz prywatny, hasło w kodzie). Jakość zaplanowano przed kodem: 8 wymagań wg
ISO/IEC 25010:2023 z mierzalnymi kryteriami akceptacji, 13 ryzyk i plan testów oparty na ryzyku.
Zestaw 338 testów automatycznych (unit, integracja z prawdziwym gitem, E2E, Hypothesis, BDD) przechodzi;
mutation score 22/22, pokrycie gałęzi 97%, ruff i Bandit bez uwag. Pomiar na korpusie 1300 przykładów
wykrył za dużo fałszywych alarmów (FPR 9,70%), a dwie poprawki obniżyły go do 0,00% przy recall 95,67%.
Decyzja: **GO warunkowe** — warunkiem jest zielony pierwszy przebieg CI (Linux, Python 3.11).

> **Zastrzeżenia:** narzędzie **demonstracyjne** — **nie zastępuje profesjonalnych skanerów sekretów**
> ani skanowania po stronie platformy; ma 7 reguł, nie skanuje historii Gita. **Testy wydajności
> (`perf`) nie są uruchamiane w CI** (niestabilne czasy runnerów). Wszystkie „klucze” w repozytorium
> to fałszywki generowane w runtime.

### Szybki start

```bash
python3 -m venv .venv && source .venv/bin/activate && python -m pip install -r requirements.txt
python -m pytest -v -m "not perf"
python -m commitseal scan .
```

Hook w repozytorium: `python -m commitseal install-hook` (wymaga Pythona 3.11+ jako `python3` podczas commita).

### Demo — zablokowany commit (prawdziwe wyjście, klucz fałszywy)

```text
$ git commit -m "dodaj konfigurację"
Zablokowane (BLOCK):
config.py:2:12  [AWS_ACCESS_KEY]  AKIA…(20 znaków)  → usuń klucz i unieważnij go u dostawcy, przenieś do zmiennej środowiskowej; świadomy wyjątek: python -m commitseal baseline accept 2c2476b7d24f3599 --reason "<uzasadnienie>"
CommitSeal: plików przeskanowanych 1, BLOCK 1, WARN 0, IGNORE 0 (znane z baseline: 0), pominiętych 0. Wynik: COMMIT ZABLOKOWANY
```

---

## 1. Opis systemu

**Cel:** zatrzymać sekret **przed** commitem — wyciek oznacza rotację klucza, koszty i incydent.

| Użytkownik | Potrzeba | Interakcja |
|---|---|---|
| Programista | nie wypuścić sekretu, nie tracić czasu na fałszywe alarmy | hook `pre-commit`, komunikat z instrukcją naprawy |
| Tech lead | wspólna polityka, kontrolowane wyjątki | `install-hook`, `baseline accept --reason`, `baseline audit` |
| Pipeline CI | automatyczna decyzja PASS/FAIL | `scan .`, kod wyjścia |

```mermaid
flowchart LR
    A[git commit] --> B[hook: scan --staged]
    B --> C[pliki z indeksu<br/>git show :ścieżka]
    C --> D{binarny lub > 1 MiB?}
    D -- tak --> S[pominięty + ostrzeżenie]
    D -- nie --> E[reguły F1 + wykluczenia F3]
    E --> F[polityka F6 + baseline F7]
    F --> G{BLOCK?}
    G -- tak --> X[kod 1: commit zablokowany]
    G -- nie --> O[kod 0: commit przechodzi]
    B -- błąd --> Y[kod 2: commit zablokowany<br/>fail-closed]
```

| Element | Decyzja | Dlaczego? |
|---|---|---|
| Reguły | 5 DOSTAWCA (AWS, GitHub, Slack, Stripe, klucz prywatny) + 2 GENERYCZNE (przypisanie hasła, entropia ≥ 4,0) w jednym `rules.py` | jedno źródło prawdy; wzorce liniowe (ReDoS) |
| Polityka | DOSTAWCA → BLOCK; GENERYCZNE → WARN (BLOCK z `--strict`) | precyzja reguł dostawców vs heurystyk |
| Źródło treści | indeks Git, nie dysk | inaczej sekret usunięty tylko z dysku przechodzi (R4) |
| Wyjście | maska `AKIA…(20 znaków)`, baseline tylko z fingerprintem | narzędzie nie może samo ujawniać sekretów |
| Kody | 0 OK/WARN · 1 BLOCK · 2 błąd narzędzia | **fail-closed**: awaria nie przepuszcza commita |

Pełna specyfikacja F1–F10 i CLI: [docs/specyfikacja.md](docs/specyfikacja.md).

## 2. Wymagania jakościowe

| Cecha ISO/IEC 25010:2023 | Priorytet | Wymaganie |
|---|---|---|
| Functional suitability | wysoki | **REQ-01** wykrywa obsługiwane sekrety; **REQ-02** mało fałszywych alarmów |
| Security | wysoki | **REQ-03** narzędzie samo nie ujawnia sekretu |
| Interaction capability | wysoki | REQ-02; **REQ-06** komunikat wystarcza do naprawy |
| Reliability | wysoki | **REQ-05** nie pada na dziwnych danych; awaria → kod 2 |
| Performance efficiency | średni | **REQ-04** commit nie jest odczuwalnie wolniejszy |
| Maintainability | średni | **REQ-07** łatwo dodać regułę, testy skuteczne |
| Compatibility | średni | **REQ-08** Python 3.11+, macOS/Linux, CRLF/BOM/cp1250 |
| Flexibility | niski | jedyna potrzeba (nowa reguła) ujęta w REQ-07 |
| Safety | niski | narzędzie nie steruje światem fizycznym |

| Trade-off | Decyzja | Dlaczego? |
|---|---|---|
| Recall vs FPR (jak FAR/FRR w FaceBank) | heurystyki tylko ostrzegają; wykluczenia hashy i słów | fałszywe alarmy prowadzą do `--no-verify`, czyli też do FN |
| Fail-closed vs wygoda | każdy błąd blokuje commit | przepuszczony sekret kosztuje więcej niż chwila przestoju |
| Znacznik inline vs bezpieczeństwo | `commitseal:ignore` nie działa dla kluczy dostawców | wyjątek dla prawdziwego klucza wymaga baseline z uzasadnieniem |

Uzasadnienia, kontrola jakości wymagań: [docs/wymagania.md](docs/wymagania.md).

## 3. Kryteria akceptacji

Progi ustala projekt (ISO/IEC 25023 podaje miary, nie progi). Recall = TP/(TP+FN), FPR = FP/(FP+TN).

| ID | Kryterium (mierzalne) | Metoda |
|---|---|---|
| REQ-01 | recall DOSTAWCA = 100%; recall całkowity ≥ 95% (≥ 300 pozytywnych) | `scripts/ewaluacja_korpusu.py` |
| REQ-02 | FPR ≤ 2% (≥ 800 negatywnych, ≥ 8 kategorii) | jw. |
| REQ-03 | 0 wyjść/baseline z więcej niż 4 znakami sekretu; ≥ 500 przykładów | Hypothesis, testy baseline |
| REQ-04 | 2000 plików / ~10 MB ≤ 5 s (mediana z 5); linia 200 000 znaków ≤ 1 s | `scripts/benchmark.py`, testy `perf` |
| REQ-05 | 0 wyjątków w ≥ 1000 przykładach fuzzingu; każdy błąd → kod 2 | Hypothesis, testy CLI |
| REQ-06 | komunikat: `plik:linia:kolumna`, reguła, maska, instrukcja — 100% testów PASS | testy formatu |
| REQ-07 | Ruff 0; C901 ≤ 10; mutation score ≥ 80%; pokrycie gałęzi ≥ 85% (wskazówka) | ruff, `scripts/mutanty.py`, pytest-cov |
| REQ-08 | Python 3.11+; macOS i Linux (CI zielone); CRLF/BOM/cp1250 | CI, testy EP |

## 4. Rejestr ryzyk

Score = P × I (1–5); progi: 1–5 niskie, 6–12 średnie, 15–25 wysokie.

| ID | Ryzyko (źródło) | P | I | Score | Reakcja |
|---|---|---|---|---|---|
| R3 | fałszywe alarmy → hook obchodzony (ludzie) | 4 | 4 | **16** | Mitigate: WARN, wykluczenia |
| R2 | sekret wypisany do logów (technologia) | 3 | 5 | **15** | Mitigate: maskowanie |
| R7 | sekret już w historii (organizacja) | 3 | 5 | **15** | Accept + Transfer: rotacja, skan platformy |
| R4 | skan dysku zamiast indeksu (technologia) | 3 | 4 | 12 | Mitigate: `git show :ścieżka` |
| R8 | `--no-verify` (ludzie) | 3 | 4 | 12 | Accept + Mitigate: skan w CI |
| R1 | FN klucza dostawcy (technologia) | 2 | 5 | 10 | Mitigate: testy reguł, korpus |
| R6 | fail-open (wymagania) | 2 | 5 | 10 | Avoid: fail-closed |
| R10 | sekret w baseline (technologia) | 2 | 5 | 10 | Avoid: tylko fingerprint |
| R13 | zakres vs termin (estymacja) | 3 | 3 | 9 | Mitigate: etapy |
| R5 | ReDoS / długa linia (technologia) | 2 | 4 | 8 | Mitigate: wzorce liniowe |
| R11 | fałszywe klucze w repo (narzędzia) | 4 | 2 | 8 | Avoid: generowanie w runtime |
| R9 | pliki > 1 MiB pomijane (technologia) | 2 | 3 | 6 | Accept: ostrzeżenie |
| R12 | kodowanie/CRLF/BOM (technologia) | 3 | 2 | 6 | Mitigate: testy EP |

| P \ I | 2 | 3 | 4 | 5 |
|---|---|---|---|---|
| **4** | R11 | | **R3** | |
| **3** | R12 | R13 | R4, R8 | **R2, R7** |
| **2** | | R9 | R5 | R1, R6, R10 |

Wiersze P = 1, 5 i kolumna I = 1 są puste. **R8:** skan w CI to ta sama logika co hook —
redundancja bez różnorodności (Ariane 5). Uzasadnienia P/I: [docs/rejestr_ryzyk.md](docs/rejestr_ryzyk.md).

## 5. Plan testów

| Element | Ustalenie |
|---|---|
| Zakres | reguły, entropia, wykluczenia, pliki, maskowanie, polityka, baseline, git, CLI, konfiguracja |
| Poza zakresem | historia Gita, weryfikacja kluczy online, Windows, badania z użytkownikami |
| Poziomy | unit · integration (prawdziwy git w `tmp_path`) · system (CLI, kody) · E2E (`git commit` z hookiem) |
| Techniki | EP; BVA (entropia 3,99/4,00/4,01, długość 19/20/21, NUL 8191/8192, 1 048 576/1 048 577 B); tablica decyzyjna TD1–TD7; przejścia stanów ST1–ST6 |
| Niefunkcjonalne | Hypothesis, perf/ReDoS, korpus, benchmark, mutanty, ruff, Bandit |
| Dane | fałszywe sekrety z `random.Random(seed)`, seed korpusu 2026, data baseline wstrzykiwana |
| ENTRY | wymagania i plan zatwierdzone; środowisko z `requirements.txt` |
| EXIT | wszystkie KA ocenione z dowodem; testy zielone; 0 otwartych defektów krytycznych; ryzyka resztkowe opisane |
| Regresja | pełny `python -m pytest -v -m "not perf"` przy każdym commicie i w CI (`.github/workflows/tests.yml`) |

Pełny plan: [docs/plan_testow.md](docs/plan_testow.md) · 21 przypadków (format z zajęć):
[docs/przypadki_testowe.md](docs/przypadki_testowe.md).

## 6. Realizacja i wyniki testów

| Poziom | Testy | Wynik |
|---|---|---|
| Unit | 308 | PASS |
| Integration (git) / E2E (hook) | 9 / 8 | PASS |
| Property (Hypothesis, 2 900 przykładów) | 6 | PASS |
| BDD (TD1–TD7 przez CLI) | 7 | PASS |
| **Razem `-m "not perf"`** | **338** | **338 passed** |
| Perf (lokalnie) | 5 | PASS |

| Pomiar | Wynik |
|---|---|
| Korpus, przebieg 1 → 2 | FPR **9,70% → 0,00%**, recall 95,67% → 95,67%, precision 74,74% → 100% |
| Korpus kontrolny (seed 2027) | FPR 0,00%, recall 96,33% |
| Benchmark (10,24 MB, 2000 plików) | mediana 1,253 s |
| Mutanty | 20/22 → **22/22** (dopisane testy dla M16, M17) |
| Pokrycie gałęzi / Ruff / Bandit | 97% / 0 / 0 |
| Dogfooding na czystym klonie | BLOCK 0, WARN 7 (identyfikatory testów w surowych logach) → kod 0 |

**Kryteria akceptacji** (dowody w [docs/wyniki_surowe/](docs/wyniki_surowe/)):

| REQ | Wynik | Status |
|---|---|---|
| REQ-01 | recall DOSTAWCA 100%, całkowity 95,67% (zapas: 2 przypadki) | **PASS** |
| REQ-02 | FPR 0,00% (przebieg 1: 9,70% FAIL) | **PASS** |
| REQ-03 | 0 ujawnień w 1 200 przykładach; baseline bez sekretu | **PASS** |
| REQ-04 | 1,253 s ≤ 5 s; najdłuższa linia 0,13 s ≤ 1 s | **PASS** |
| REQ-05 | 0 wyjątków w 1 200 przykładach fuzzingu; błędy → kod 2 | **PASS** |
| REQ-06 | 100% testów formatu | **PASS** |
| REQ-07 | Ruff 0, C901 ≤ 10, mutanty 100%, pokrycie 97% | **PASS** |
| REQ-08 | macOS + Python 3.12 + CRLF/BOM/cp1250: PASS; Linux i 3.11: CI skonfigurowane, **jeszcze nieuruchomione** | **NIEOCENIONE w pełni** |

**Defekty** (wszystkie zamknięte): D-01 blok PEM raportowany 4×; D-02 UUID osadzony w tokenie (45 FP);
D-03 tokeny ze słów (52 FP, luka specyfikacji F3); D-04 skrypt mutantów nie kopiował `features/`.
Szczegóły: [docs/wyniki.md](docs/wyniki.md) · [docs/dziennik_defektow.md](docs/dziennik_defektow.md) ·
śledzalność RISK → REQ → TEST → RESULT: [docs/sledzalnosc.md](docs/sledzalnosc.md).

### Decyzja GO / NO-GO

| Kryterium EXIT | Stan |
|---|---|
| KA o wysokim priorytecie (REQ-01, 02, 03, 05) | PASS |
| Wszystkie KA ocenione | 7/8 — REQ-08 czeka na CI |
| Otwarte defekty krytyczne | 0 |
| Ryzyka resztkowe opisane | tak (sekcja 7) |

**GO warunkowe:** narzędzie można przekazać do użycia; warunek — zielony pierwszy przebieg
`tests.yml` (Ubuntu 3.11/3.12, macOS 3.12). Czerwony przebieg = NO-GO do czasu poprawki.

## 7. Wnioski

| Pytanie | Odpowiedź |
|---|---|
| Czy spełnia wymagania? | Tak dla 7/8 KA; REQ-08 częściowo (brak przebiegu CI). REQ-01 z małym zapasem. |
| Co dał proces jakości? | Pomiar ujawnił FPR 9,70% (REQ-02 FAIL) → analiza przyczyn → 2 poprawki → 0,00%. Mutanty ujawniły 2 brakujące testy. |

| Najbardziej ryzykowny obszar | Dlaczego |
|---|---|
| R3 — fałszywe alarmy → obchodzenie | FPR 0% to wynik na korpusie, z którego wyprowadzono poprawki (częściowe przeuczenie); w surowych logach pytest nadal pojawiają się WARN na identyfikatorach testów |
| FN po poprawce D-03 | filtr słów ukrywa 16–19% losowych sekretów z samych małych (lub wielkich) liter i cyfr |
| FN reguły haseł | `DB_PASSWORD="…"` i `"password": "…"` niewykrywane (wzorzec F1) — 13 FN w korpusie |
| FN dla sekretów hex | świadomie wykluczone (hashe), zaakceptowane ryzyko |
| R7 — historia Gita | narzędzie widzi tylko nowe zmiany |
| R8 — `--no-verify` | CI uruchamia tę samą logikę — brak różnorodności |

| Co poprawić | Efekt |
|---|---|
| Skan historii Gita | ogranicza R7 |
| Weryfikacja klucza u dostawcy (z Mockiem w testach) | mniej FP i priorytet aktywnych kluczy |
| Hook po stronie serwera | `--no-verify` nie omija kontroli |
| Drugie, niezależne narzędzie w CI | różnorodność zamiast redundancji |
| Eksport SARIF | integracja z platformą |
| Wzorzec haseł z prefiksami (`DB_PASSWORD`) i JSON | wyższy recall |
| Wsparcie Windows | szerszy REQ-08 |

**Czego testy nie dowodzą:** wykonaliśmy **weryfikację** (zgodność ze specyfikacją), nie **walidację** —
nie badaliśmy prawdziwych użytkowników ani tego, czy komunikaty faktycznie zmniejszają obchodzenie hooka.
Korpus jest syntetyczny; wyniki na prawdziwych repozytoriach mogą być gorsze.

---

**Struktura:** `commitseal/` (kod) · `tests/` · `features/` (BDD) · `scripts/` (korpus, benchmark,
mutanty) · `docs/` (szczegóły, wyniki surowe, [kopia README sprzed ETAPU 8](docs/archiwum/README_przed_ETAP8.md)) ·
`.github/workflows/tests.yml` (CI).
