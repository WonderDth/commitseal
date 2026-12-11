# CommitSeal — zarządzanie jakością narzędzia blokującego wycieki sekretów

> Projekt zaliczeniowy — **Zarządzanie jakością**, Uniwersytet Łódzki, WFiIS, semestr zimowy 2026/2027.
> Status: **ETAP 1 — planowanie jakości (przed implementacją)**. Sekcje 6–7 zostaną uzupełnione po wykonaniu testów.
>
> **Dokumentacja planistyczna powstała przed implementacją (patrz historia commitów).**

CommitSeal to narzędzie CLI w Pythonie, które blokuje commit w Git, jeśli w zmienianych plikach
znajduje się sekret (klucz API, token, klucz prywatny, hasło wpisane w kod). Działa jako hook
`pre-commit` oraz jako krok w CI.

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

_Do uzupełnienia w ETAPIE 1: ryzyka (P × I), priorytety, reakcje, macierz 5×5._

## 5. Plan testów

_Do uzupełnienia w ETAPIE 1: zakres, poziomy, techniki, dane i środowisko, ENTRY / EXIT._

## 6. Realizacja i wyniki testów

_Do uzupełnienia w ETAPIE 8 na podstawie faktycznie uruchomionych komend (`docs/wyniki_surowe/`)._

## 7. Wnioski

_Do uzupełnienia w ETAPIE 8: spełnienie wymagań, obszary ryzykowne, możliwe usprawnienia._

---

## Środowisko deweloperskie

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q -m "not perf"
.venv/bin/ruff check .
```

Wymagany Python **3.11+**. Rdzeń narzędzia korzysta wyłącznie z biblioteki standardowej.
