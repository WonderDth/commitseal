> **Kopia zapasowa** README sprzed ETAPU 8 (stan po ETAPIE 7, commit abe4bf3). Aktualny raport: [README.md](../../README.md).

# CommitSeal — zarządzanie jakością narzędzia blokującego wycieki sekretów

> Projekt zaliczeniowy — **Zarządzanie jakością**, Uniwersytet Łódzki, WFiIS, semestr zimowy 2026/2027.
> Status: **ETAP 1 — planowanie jakości (przed implementacją)**. Sekcje 6–7 zostaną uzupełnione po wykonaniu testów.
>
> **Dokumentacja planistyczna powstała przed implementacją (patrz historia commitów).**

CommitSeal to narzędzie CLI w Pythonie, które blokuje commit w Git, jeśli w zmienianych plikach
znajduje się sekret (klucz API, token, klucz prywatny, hasło wpisane w kod). Działa jako hook
`pre-commit` oraz jako krok w CI.

> **Zastrzeżenia**
> - To **narzędzie demonstracyjne** przygotowane na potrzeby projektu z zarządzania jakością.
>   **Nie zastępuje profesjonalnych skanerów sekretów** ani skanowania po stronie platformy (np. GitHub
>   secret scanning / push protection). Obsługuje tylko 7 reguł opisanych w sekcji 1.4.
> - Nie skanuje historii Gita i nie weryfikuje kluczy u dostawców (sekcja 5.1 — poza zakresem).
> - **Nie wszystko jest testowane w CI:** testy wydajności (marker `perf`) uruchamiamy tylko lokalnie,
>   bo współdzielone runnery CI dają niestabilne czasy (testy flaky).
> - Wszystkie „klucze” w testach są fałszywe i generowane w runtime — w repozytorium nie ma prawdziwych sekretów.

## Spis treści

1. [Opis systemu](#1-opis-systemu)
2. [Wymagania jakościowe](#2-wymagania-jakościowe)
3. [Kryteria akceptacji](#3-kryteria-akceptacji)
4. [Rejestr ryzyk](#4-rejestr-ryzyk)
5. [Plan testów](#5-plan-testów)
6. [Realizacja i wyniki testów](#6-realizacja-i-wyniki-testów)
7. [Wnioski](#7-wnioski)

---

## 1. Opis systemu

### 1.1 Cel

Zapobiegać wyciekom danych uwierzytelniających (klucze API, tokeny, klucze prywatne, hasła w kodzie)
do repozytorium Git. Wyciek oznacza konieczność rotacji klucza, koszty i incydent bezpieczeństwa —
taniej jest zatrzymać sekret **przed** commitem niż usuwać go z historii.

### 1.2 Główni użytkownicy

| Użytkownik | Potrzeba | Interakcja z CommitSeal |
|---|---|---|
| Programista | Nie wypuścić sekretu przypadkiem, nie tracić czasu na fałszywe alarmy | Hook `pre-commit` przy każdym `git commit`; czyta komunikat i poprawia kod |
| Tech lead / maintainer | Spójna polityka w zespole, kontrolowane wyjątki | `install-hook`, `baseline accept` z uzasadnieniem, `baseline audit` |
| Pipeline CI | Automatyczna decyzja PASS/FAIL | `scan .` na całym repozytorium; decyduje kod wyjścia |

### 1.3 Podstawowy sposób działania

1. Pobranie listy plików z indeksu Git (staged) albo podanych ścieżek.
2. Odczyt treści **z indeksu** (`git show :<ścieżka>`), nie z dysku.
3. Pominięcie plików binarnych i zbyt dużych (z ostrzeżeniem).
4. Skan linii regułami (DOSTAWCA + GENERYCZNE) i wykluczenia fałszywych alarmów.
5. Polityka (BLOCK / WARN / IGNORE) z uwzględnieniem baseline i znacznika `commitseal:ignore`.
6. Wypisanie **zamaskowanych** znalezisk i kod wyjścia 0 / 1 / 2.

```mermaid
flowchart TD
    A[git commit] --> B[hook pre-commit<br/>python3 -m commitseal scan --staged]
    B --> C{git dostępny?<br/>konfiguracja poprawna?}
    C -- nie --> E2[kod 2: błąd narzędzia<br/>commit ZABLOKOWANY]
    C -- tak --> D[lista plików staged<br/>git diff --cached --name-only -z]
    D --> F[treść z indeksu<br/>git show :ścieżka]
    F --> G{binarny lub<br/>większy niż 1 MiB?}
    G -- tak --> S[pominięty + ostrzeżenie<br/>SKIPPED_BINARY / SKIPPED_TOO_LARGE]
    G -- nie --> H[skan linii regułami F1-F3]
    H -- wyjątek --> E2
    H --> J[polityka F6 + baseline F7]
    S --> K
    J --> K{co najmniej jedno BLOCK?}
    K -- tak --> E1[kod 1: zamaskowane znaleziska<br/>commit ZABLOKOWANY]
    K -- nie --> E0[kod 0: commit przechodzi<br/>ewentualne WARN]
```

### 1.4 Zakres funkcjonalny (skrót specyfikacji)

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

### 1.5 Kody wyjścia

| Kod | Znaczenie | Efekt w hooku |
|---|---|---|
| 0 | Brak znalezisk lub tylko WARN | Commit przechodzi |
| 1 | Co najmniej jedno BLOCK | Commit zablokowany |
| 2 | Błąd narzędzia (brak gita, zła konfiguracja, nieobsłużony wyjątek) | Commit zablokowany (fail-closed) |

### 1.6 Interfejs CLI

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

## 2. Wymagania jakościowe

Model: **ISO/IEC 25010:2023** (9 cech jakości produktu). Nie wszystkie cechy są równie ważne —
priorytet wynika z celu systemu i z rejestru ryzyk (sekcja 4).

### 2.1 Priorytety cech jakości

| Cecha 25010 | Priorytet | Dlaczego? | Wymaganie |
|---|---|---|---|
| Functional suitability | **wysoki** | Wykrywanie sekretów to sens istnienia narzędzia | REQ-01, REQ-02 |
| Security | **wysoki** | Narzędzie przetwarza sekrety — samo nie może ich ujawniać | REQ-03 |
| Interaction capability | **wysoki** | Fałszywe alarmy i niejasne komunikaty → obchodzenie hooka (R3) | REQ-02, REQ-06 |
| Reliability | **wysoki** | Awaria nie może przepuścić commita (fail-closed) | REQ-05 |
| Performance efficiency | średni | Hook działa przy każdym commicie; wolny hook jest wyłączany | REQ-04 |
| Maintainability | średni | Nowe formaty kluczy pojawiają się często — reguły muszą być łatwe do dodania | REQ-07 |
| Compatibility | średni | Zespół pracuje na macOS i Linux, pliki mają różne kodowania | REQ-08 |
| Flexibility | niski | Jedyna potrzebna elastyczność to dodanie reguły — ujęte w REQ-07; inne platformy (Windows, serwer Git) poza zakresem | — |
| Safety | niski | Narzędzie nie steruje światem fizycznym; awaria nie zagraża zdrowiu, życiu ani środowisku | — |

### 2.2 Wymagania jakościowe

| ID | Cecha 25010 | Wymaganie | Dlaczego? | Ryzyka |
|---|---|---|---|---|
| REQ-01 | Functional suitability (poprawność) | Wykrywa sekrety obsługiwanych typów | Każdy przeoczony klucz dostawcy to potencjalny incydent | R1 |
| REQ-02 | Interaction capability / Functional suitability | Niski poziom fałszywych alarmów | Zbyt wiele alarmów → `--no-verify` lub usunięcie hooka; narzędzie przestaje chronić | R3 |
| REQ-03 | Security (poufność) | Narzędzie samo nie ujawnia sekretu (wyjście, JSON, baseline) | Logi CI są często szeroko dostępne | R2, R10 |
| REQ-04 | Performance efficiency | Commit nie jest odczuwalnie spowolniony; brak zawieszeń | Wolny hook = obchodzony hook; ReDoS = zawieszony commit | R5 |
| REQ-05 | Reliability (odporność na błędy) | Nie pada na nietypowych danych; awaria nie przepuszcza commita | Repozytoria zawierają dowolne bajty; fail-open byłby cichą dziurą | R6, R12 |
| REQ-06 | Interaction capability | Komunikat pozwala naprawić problem bez dokumentacji | Szybka naprawa zmniejsza pokusę obejścia hooka | R3 |
| REQ-07 | Maintainability | Łatwo dodać regułę, kod zrozumiały i dobrze przetestowany | Utrzymanie przez studentów / mały zespół; testy chronią przed regresją | R1, R13 |
| REQ-08 | Compatibility | Działa w typowym środowisku zespołu (Python 3.11+, macOS, Linux, CRLF/BOM/cp1250) | Różne systemy i edytory w zespole | R12 |

### 2.3 Kontrola jakości samych wymagań

| Cecha dobrego wymagania | Jak zapewniona |
|---|---|
| Jednoznaczne | Specyfikacja F1–F10 podaje dokładne wzorce, progi i zachowanie na granicach (np. 1 048 576 B skanowany, 1 048 577 B nie) |
| Kompletne | Każda cecha o priorytecie wysokim/średnim ma co najmniej jedno REQ; tablica decyzyjna F6 pokrywa wszystkie kombinacje warunków |
| Niesprzeczne | Konflikt REQ-01 (recall) vs REQ-02 (FPR) rozwiązany polityką F6 (patrz 2.4) |
| Wykonalne | Rdzeń tylko w bibliotece standardowej; progi sprawdzone pod kątem realizmu na etapie planowania |
| Weryfikowalne | Każde REQ ma liczbowe kryterium akceptacji i metodę pomiaru (sekcja 3) |
| Atomowe | Jedno REQ = jedna cecha jakości i jedna mierzalna właściwość (REQ-07 mierzy kilka wskaźników jednej cechy) |
| Śledzalne | Łańcuch **RISK → REQ → TEST → RESULT** (sekcje 4, 5.12, 6) |

### 2.4 Trade-offy

| Trade-off | Napięcie | Decyzja | Dlaczego? |
|---|---|---|---|
| **Recall vs FPR** (analogia FAR/FRR z przykładu FaceBank) | Fałszywa akceptacja (FN — sekret przechodzi) vs fałszywe odrzucenie (FP — czysty commit zablokowany). Niższy próg entropii = więcej wykrytych sekretów, ale i więcej alarmów | Reguły DOSTAWCA (wysoka precyzja) → BLOCK; reguły GENERYCZNE (niska precyzja) → domyślnie WARN, BLOCK dopiero z `--strict` | FN dla klucza dostawcy jest bardzo kosztowny; FP generycznych powoduje obchodzenie hooka — czyli też FN, tylko odroczony |
| Wykluczenie czystego hex | FN dla sekretów zapisanych w hex vs setki alarmów na git SHA / sha256 | Hex nie jest zgłaszany przez regułę entropii — **zaakceptowane ryzyko** | Hashe są w repozytoriach wszechobecne; bez wykluczenia FPR byłby nie do przyjęcia |
| **Fail-closed vs wygoda** | Błąd narzędzia blokuje pracę programisty | Każdy błąd → kod 2 → commit zablokowany, z czytelnym komunikatem. `--no-verify` istnieje — ryzyko zaakceptowane (R8) | Przepuszczony sekret kosztuje więcej (rotacja, incydent) niż chwila przestoju |
| Znacznik inline vs bezpieczeństwo | `commitseal:ignore` jest wygodny, ale łatwy do nadużycia | Znacznik działa tylko dla GENERYCZNYCH; dla DOSTAWCY wymagany baseline z uzasadnieniem | Wyjątek dla prawdziwego klucza musi być świadomą, udokumentowaną decyzją |
| Wydajność vs kompletność | Pliki > 1 MiB spowalniają skan | Pomijane **z ostrzeżeniem** (R9) | Duże pliki to zwykle dane/artefakty; ostrzeżenie zamiast cichego pominięcia |

## 3. Kryteria akceptacji

Miary w duchu **ISO/IEC 25023**; **progi ustala projekt, nie norma**. Każde kryterium ma metodę
pomiaru i plik z dowodem w `docs/wyniki_surowe/` (uzupełniany w ETAPACH 5–8).

Definicje: TP — sekret wykryty, FN — sekret przeoczony, FP — alarm na czystych danych, TN — brak alarmu na czystych danych.
**Recall** = TP / (TP + FN), **FPR** = FP / (FP + TN), **precision** = TP / (TP + FP).

| ID | Miara | Próg akceptacji | Metoda / narzędzie | Dowód | Dlaczego taki próg? |
|---|---|---|---|---|---|
| REQ-01 | Recall reguł DOSTAWCA; recall całkowity | DOSTAWCA = **100%**; całkowity **≥ 95%** na korpusie z ≥ 300 przykładami pozytywnymi | `scripts/ewaluacja_korpusu.py` (seed 2026) | `korpus_przebieg*.json` | Klucze dostawców mają ścisły format — każde przeoczenie to błąd reguły; generyczne są z natury niepewne |
| REQ-02 | FPR | **≤ 2%** na ≥ 800 przykładach negatywnych w ≥ 8 kategoriach | `scripts/ewaluacja_korpusu.py` | `korpus_przebieg*.json` | Założenie projektowe: częstsze alarmy podważają zaufanie do hooka; ≥ 8 kategorii, by FPR nie był „dopasowany” do jednego typu danych |
| REQ-03 | Liczba ujawnień: wyjście (text/JSON) lub baseline zawiera więcej niż 4 pierwsze znaki sekretu | **0** przypadków; test własności ≥ 500 przykładów | Hypothesis + testy baseline | wynik pytest | Poufność jest binarna — jedno ujawnienie to wyciek |
| REQ-04 | Czas skanu | 2000 plików / ~10 MB **≤ 5 s** (mediana z 5 przebiegów, sprzęt opisany); linia 200 000 znaków **≤ 1 s** | `scripts/benchmark.py`, testy `perf` | `benchmark.txt` | Mediana jest odporna na wartości odstające (rozgrzewka cache); 1 s na patologiczną linię wyklucza ReDoS |
| REQ-05 | Nieobsłużone wyjątki; kod przy błędzie | **0** wyjątków w fuzzingu (≥ 1000 przykładów bajtów/tekstu); każdy błąd → kod **2** | Hypothesis, testy CLI | wynik pytest | Każdy nieobsłużony wyjątek to potencjalny fail-open |
| REQ-06 | Kompletność komunikatu | Każdy komunikat zawiera `plik:linia:kolumna`, ID reguły, zamaskowany fragment i instrukcję; **100%** testów formatu PASS | testy jednostkowe formatu | wynik pytest | Brak dowolnego elementu zmusza do szukania w dokumentacji |
| REQ-07 | Analiza statyczna; złożoność; mutation score; pokrycie | Reguły w 1 module; Ruff **0** błędów; C901 **≤ 10**; mutation score **≥ 80%**; pokrycie gałęzi ≥ 85% (**tylko wskazówka**) | `ruff`, `scripts/mutanty.py`, `pytest-cov` | `ruff.txt`, `mutanty.md`, `pokrycie.txt` | Coverage ≠ jakość (nie mierzy asercji) — dlatego główną miarą skuteczności testów jest mutation score |
| REQ-08 | Środowiska i kodowania | Python 3.11+; macOS i Linux (CI zielone); pliki CRLF / BOM / cp1250 obsłużone | macierz CI, testy EP plików | log CI, wynik pytest | Typowe środowisko zespołu; Windows świadomie poza zakresem |

## 4. Rejestr ryzyk

Skala: prawdopodobieństwo **P** i skutek **I** w skali 1–5; **Score = P × I**.
Progi: **1–5 niskie**, **6–12 średnie**, **15–25 wysokie**. Reakcje: **Avoid / Mitigate / Transfer / Accept**.
Źródła ryzyk wg Sommerville’a: technologia, ludzie, organizacja, narzędzia, wymagania, estymacja.

### 4.1 Rejestr

| ID | Ryzyko | Źródło | P | I | Score | Poziom | Uzasadnienie P / I | Reakcja | REQ / test |
|---|---|---|---|---|---|---|---|---|---|
| R1 | Prawdziwy klucz dostawcy nie zostaje wykryty (FN) | technologia | 2 | 5 | 10 | średnie | P: formaty kluczy są ścisłe i testowane wprost, ale dostawcy zmieniają formaty; I: niewykryty klucz to pełny incydent | Mitigate | REQ-01, korpus, testy reguł |
| R2 | Narzędzie wypisuje pełny sekret do terminala / logów CI | technologia | 3 | 5 | 15 | **wysokie** | P: wypisanie dopasowania „wprost” to najprostsza i częsta implementacja; I: log CI ujawnia sekret wielu osobom | Mitigate (maskowanie F5 wszędzie) | REQ-03, Hypothesis |
| R3 | Za dużo fałszywych alarmów → `--no-verify` / usunięcie hooka | ludzie | 4 | 4 | 16 | **wysokie** | P: reguły entropii z natury łapią hashe i identyfikatory; I: wyłączony hook nie chroni przed niczym | Mitigate (WARN dla generycznych, wykluczenia F3) | REQ-02, REQ-06 |
| R4 | Skan working tree zamiast indeksu → sekret przechodzi | technologia | 3 | 4 | 12 | średnie | P: czytanie z dysku to naturalny pierwszy pomysł; I: sekret trafia do commita mimo „zielonego” hooka | Mitigate (`git show :ścieżka`) | test integracyjny index vs working tree |
| R5 | ReDoS / bardzo długa linia zawiesza commit | technologia | 2 | 4 | 8 | średnie | P: wzorce są liniowe z założenia, ale pliki minifikowane mają ogromne linie; I: zawieszony commit blokuje pracę | Mitigate (wzorce liniowe, testy perf) | REQ-04, testy perf |
| R6 | Awaria narzędzia przepuszcza commit (fail-open) | wymagania | 2 | 5 | 10 | średnie | P: fail-closed jest wymagany wprost w specyfikacji; I: cicha dziura — nikt nie wie, że ochrona nie działa | Avoid (fail-closed w projekcie) | REQ-05, mutant „kod 2 → 0” |
| R7 | Sekret jest już w historii Gita (narzędzie widzi tylko nowe zmiany) | organizacja | 3 | 5 | 15 | **wysokie** | P: istniejące repozytoria często mają stare sekrety; I: sekret w historii jest tak samo dostępny jak w bieżącym kodzie | Accept + Transfer (rotacja klucza u dostawcy, skanowanie po stronie platformy) | poza zakresem — opisane |
| R8 | Obejście hooka `--no-verify` | ludzie | 3 | 4 | 12 | średnie | P: flaga jest powszechnie znana i używana „na szybko”; I: commit z sekretem bez żadnej kontroli lokalnej | Accept + Mitigate (skan w CI) | CI |
| R9 | Pliki > 1 MiB pomijane | technologia | 2 | 3 | 6 | średnie | P: sekrety rzadko są w dużych plikach danych; I: możliwy FN, ale użytkownik widzi ostrzeżenie | Accept (ostrzeżenie w wyniku) | BVA rozmiaru |
| R10 | Sekret zapisany w pliku baseline | technologia | 2 | 5 | 10 | średnie | P: kuszące jest zapisanie wartości „dla czytelności”; I: baseline jest commitowany — wyciek | Avoid (tylko fingerprint) | test baseline |
| R11 | Fałszywe klucze w testach blokują push (GitHub push protection) / własny skan repo | narzędzia | 4 | 2 | 8 | średnie | P: testy reguł wymagają przykładów kluczy; I: blokada pushu i czerwony dogfooding, bez wycieku | Avoid (sekrety testowe generowane w runtime) | dogfooding w CI |
| R12 | Kodowanie / CRLF / BOM → zły numer linii lub pominięte dopasowanie | technologia | 3 | 2 | 6 | średnie | P: repozytoria mieszają kodowania i końce linii; I: mylący komunikat lub pojedynczy FN | Mitigate | testy EP plików |
| R13 | Za duży zakres na termin 2 dni | estymacja | 3 | 3 | 9 | średnie | P: zakres obejmuje kod, testy, korpus, mutacje i raport; I: niekompletny projekt lub spadek jakości dokumentacji | Mitigate (etapy, najpierw rdzeń) | plan etapów |

### 4.2 Macierz 5×5 (P × I)

| P \ I | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| **5** | 5 | 10 | 15 | 20 | 25 |
| **4** | 4 | 8: **R11** | 12 | 16: **R3** | 20 |
| **3** | 3 | 6: **R12** | 9: **R13** | 12: **R4, R8** | 15: **R2, R7** |
| **2** | 2 | 4 | 6: **R9** | 8: **R5** | 10: **R1, R6, R10** |
| **1** | 1 | 2 | 3 | 4 | 5 |

Wartość w komórce = score. Strefa wysoka (≥ 15): R3, R2, R7.

### 4.3 Priorytetyzacja i wpływ na plan testów

| Priorytet | Ryzyka (score) | Konsekwencja dla jakości |
|---|---|---|
| 1 — wysokie | R3 (16), R2 (15), R7 (15) | R3: korpus negatywny ≥ 800 przykładów i KA FPR; R2: testy własności maskowania i pełnego wyjścia; R7: świadomie poza zakresem — opisane jako ryzyko resztkowe |
| 2 — średnie, I ≥ 4 | R4, R8 (12), R1, R6, R10 (10), R5 (8) | Testy integracyjne z prawdziwym gitem (R4), dogfooding w CI (R8), korpus pozytywny (R1), mutant fail-open (R6), test zawartości baseline (R10), testy perf (R5) |
| 3 — średnie, I ≤ 3 | R13 (9), R11 (8), R9, R12 (6) | Plan etapów (R13), generator fałszywych kluczy (R11), BVA rozmiaru (R9), EP kodowań (R12) |

**Uwaga (R8, Ariane 5):** skan w CI uruchamia **tę samą logikę** co hook. To redundancja bez różnorodności —
chroni przed `--no-verify`, ale **nie** przed błędem w regułach (wspólny błąd przechodzi przez obie warstwy).
Prawdziwą różnorodność dałoby drugie, niezależne narzędzie w CI — opisane jako usprawnienie w sekcji 7.

## 5. Plan testów

Podejście **oparte na ryzyku**: najwięcej testów tam, gdzie score ryzyka jest najwyższy (sekcja 4.3).
Szczegółowe przypadki testowe: [`docs/przypadki_testowe.md`](docs/przypadki_testowe.md).

### 5.1 Zakres

| W zakresie | Poza zakresem | Dlaczego poza zakresem? |
|---|---|---|
| Reguły F1, entropia F2, wykluczenia F3 | Skan **historii** Gita (R7) | Inny problem (przepisywanie historii, rotacja kluczy); narzędzie chroni nowe zmiany |
| Obsługa plików F4 (binarne, rozmiar, kodowania) | **Weryfikacja kluczy online** u dostawcy | Wymaga sieci i prawdziwych kluczy; nie da się testować deterministycznie |
| Maskowanie F5, polityka F6, baseline F7 | **Windows** | Brak środowiska testowego; zakres zespołu to macOS / Linux |
| Integracja z Git F8 (indeks, hook), CLI F9, konfiguracja F10 | Hook po stronie serwera, integracje z platformami (SARIF itp.) | Ograniczony czas (R13); opisane jako usprawnienia |
| Niefunkcjonalne: poufność, odporność, wydajność, utrzymywalność | Badania z prawdziwymi użytkownikami (walidacja) | Projekt weryfikuje zgodność ze specyfikacją; walidacja wymagałaby badań z zespołem |

### 5.2 Poziomy testów

| Poziom | Co testujemy | Narzędzia | Katalog | Ryzyka |
|---|---|---|---|---|
| Unit | Funkcje czyste: reguły, entropia, wykluczenia, maskowanie, skaner, polityka, baseline, konfiguracja | `pytest`, `parametrize`, AAA | `tests/unit/` | R1, R2, R3, R9, R10, R12 |
| Integration | Współpraca z **prawdziwym gitem** w `tmp_path`: indeks vs working tree, nazwy plików, pliki usunięte | `pytest`, marker `integration`, pominięcie gdy brak `git` | `tests/integration/` | R4 |
| System | CLI jako całość: kody wyjścia 0/1/2, format komunikatu, JSON, zmienne środowiskowe | `pytest`, `monkeypatch`, `Mock` | `tests/unit/test_cli.py` | R2, R6 |
| E2E | `install-hook` + prawdziwy `git commit` z sekretem i bez | `pytest` + `git` w `tmp_path` | `tests/integration/` | R4, R6 |
| Niefunkcjonalne | Własności (Hypothesis), wydajność / ReDoS, korpus ewaluacyjny, mutacje, analiza statyczna | `hypothesis`, marker `perf`, skrypty | `tests/property/`, `tests/perf/`, `scripts/` | R1, R2, R3, R5, R6 |

### 5.3 Techniki projektowania testów (konkretne wartości)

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

### 5.4 Testy niefunkcjonalne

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

### 5.5 Dane testowe i środowisko

| Element | Ustalenie | Dlaczego? |
|---|---|---|
| Fałszywe sekrety | Generowane w runtime w `tests/helpers/fake_secrets.py` (prefiks + losowe znaki, `random.Random(seed)`); **zero dosłownych sekretów w repo** | GitHub push protection nie zablokuje pushu; dogfooding `scan .` = 0 (R11) |
| Determinizm | Stałe seedy (korpus: 2026), wstrzykiwana data w baseline | Powtarzalne wyniki; brak testów flaky |
| Repozytoria Git | Tymczasowe w `tmp_path` (`git init`, lokalne `user.name/email`) | Izolacja od repozytorium projektu i konfiguracji użytkownika |
| Środowisko lokalne | macOS, Python 3.12 w `.venv` | Środowisko autora |
| CI | GitHub Actions, plik `.github/workflows/tests.yml`, wyzwalany `on: [push, pull_request]`: checkout → setup-python → `requirements.txt` + `requirements-optional.txt` → kroki jakości; `ubuntu-latest` (3.11, 3.12), `macos-latest` (3.12) | REQ-08; testy `perf` poza CI — współdzielone runnery dają niestabilne czasy (flaky) |

### 5.6 Kryteria wejścia i wyjścia

| | Kryteria |
|---|---|
| **ENTRY** | Specyfikacja F1–F10 i wymagania REQ-01..08 zatwierdzone (ten dokument); środowisko `.venv` z `requirements.txt`; generator fałszywych sekretów gotowy przed testami reguł |
| **EXIT** | Wszystkie KA REQ-01..08 ocenione (PASS/FAIL z dowodem w `docs/wyniki_surowe/`); `python -m pytest -v -m "not perf"` zielone; brak otwartych defektów krytycznych w dzienniku defektów; ryzyka resztkowe opisane |

### 5.7 Smoke / sanity / regression

| Rodzaj | Zakres | Kiedy |
|---|---|---|
| Smoke | Import pakietu, `python -m commitseal scan` na czystym pliku → 0, na pliku z fałszywym kluczem → 1 | Po każdej większej zmianie |
| Sanity | Testy modułu, którego dotyczyła poprawka (np. tylko `test_masking.py` po zmianie maskowania) | Po poprawce defektu |
| Regression | Pełny `python -m pytest -v -m "not perf"` | Przed każdym commitem i w CI przy każdym pushu |

### 5.8 Raportowanie i decyzja GO / NO-GO

- Wyniki z faktycznie uruchomionych komend → `docs/wyniki_surowe/`; podsumowanie w sekcji 6 (tabela KA → PASS/FAIL).
- Każdy prawdziwy FAIL → wpis w [`docs/dziennik_defektow.md`](docs/dziennik_defektow.md) (ID, test, objaw, przyczyna, poprawka, commit).
- **GO**, gdy spełnione kryteria EXIT, a KA o priorytecie wysokim (REQ-01, 02, 03, 05) mają PASS.
  **NO-GO**, gdy którekolwiek z nich ma FAIL bez akceptowalnego uzasadnienia lub istnieje otwarty defekt krytyczny.
  **Dlaczego?** Cechy o wysokim priorytecie bezpośrednio odpowiadają za ryzyka R1, R2, R3, R6.

### 5.9 Definition of Done (zmiany w kodzie)

Testy napisane (gdzie naturalne — najpierw RED), `python -m pytest -v -m "not perf"` zielone, `ruff check .` = 0 błędów,
brak dosłownych sekretów, mały commit w konwencji Conventional Commits.

### 5.10 Planowana śledzalność RISK → REQ → TEST

Kolumna RESULT zostanie uzupełniona w ETAPIE 8.

| RISK | REQ | TEST (przypadki z `docs/przypadki_testowe.md`) | RESULT |
|---|---|---|---|
| R1 | REQ-01 | TC-01, TC-02, TC-06, korpus | do uzupełnienia |
| R2 | REQ-03 | TC-07, TC-19 | do uzupełnienia |
| R3 | REQ-02, REQ-06 | TC-03, TC-04, TC-05, TC-11, TC-16, korpus | do uzupełnienia |
| R4 | REQ-01 | TC-17, TC-18 | do uzupełnienia |
| R5 | REQ-04 | TC-20, benchmark | do uzupełnienia |
| R6 | REQ-05 | TC-14, TC-15, TC-21, mutant „kod 2 → 0” | do uzupełnienia |
| R7 | — | poza zakresem (opis) | ryzyko resztkowe |
| R8 | — | dogfooding w CI | do uzupełnienia |
| R9 | — | TC-08, TC-09 | do uzupełnienia |
| R10 | REQ-03 | TC-12, TC-13 | do uzupełnienia |
| R11 | — | dogfooding `scan .` = 0 | do uzupełnienia |
| R12 | REQ-08 | TC-10 | do uzupełnienia |
| R13 | — | plan etapów (historia commitów) | do uzupełnienia |

## 6. Realizacja i wyniki testów

_Do uzupełnienia w ETAPIE 8 na podstawie faktycznie uruchomionych komend (`docs/wyniki_surowe/`)._

## 7. Wnioski

_Do uzupełnienia w ETAPIE 8: spełnienie wymagań, obszary ryzykowne, możliwe usprawnienia._

---

## Środowisko deweloperskie

Komendy uruchamiamy zawsze przez `python -m …` (`python -m pytest`, `python -m commitseal`), nie samo `pytest`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -r requirements-optional.txt   # opcjonalnie: scenariusze BDD
python -m pytest -v -m "not perf"                     # pełna regresja (bez testów wydajności)
python -m pytest -v -m perf                           # testy wydajności — tylko lokalnie
ruff check .
python -m commitseal scan .
```

Wymagany Python **3.11+**. Rdzeń narzędzia korzysta wyłącznie z biblioteki standardowej.
