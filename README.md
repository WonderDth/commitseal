# CommitSeal — zarządzanie jakością narzędzia blokującego wycieki sekretów

Projekt zaliczeniowy z przedmiotu Zarządzanie jakością (Uniwersytet Łódzki, WFiIS, semestr zimowy 2026/2027).
Dokumentacja planistyczna (wymagania, ryzyka, plan testów) powstała przed implementacją — widać to w historii
commitów (`cf5f29a`, `776f372`). Przypadki testowe: [docs/przypadki_testowe.md](docs/przypadki_testowe.md),
dziennik defektów: [docs/dziennik_defektow.md](docs/dziennik_defektow.md), surowe wyniki pomiarów:
[docs/wyniki_surowe/](docs/wyniki_surowe/), mapa testów: [TESTY_PRZEWODNIK_PL.md](TESTY_PRZEWODNIK_PL.md).

Uruchomienie (Python 3.11+):

```bash
python3 -m venv .venv && source .venv/bin/activate && python -m pip install -r requirements.txt
python -m pytest -q
python -m commitseal scan .
```

Zastrzeżenie: to narzędzie demonstracyjne, które nie zastępuje profesjonalnych skanerów sekretów.
Wszystkie klucze w testach są fałszywe i generowane w trakcie testów.

## 1. Opis systemu

CommitSeal to narzędzie wiersza poleceń w Pythonie, które blokuje commit w Git, jeśli w zmienianych plikach
znajduje się sekret: klucz API, token, klucz prywatny albo hasło wpisane w kod. Celem jest zatrzymanie sekretu
przed commitem, bo usunięcie go z historii jest trudne, a wyciek i tak wymaga unieważnienia klucza.

Główni użytkownicy to programista (hook uruchamia się przy każdym `git commit`), tech lead lub maintainer
(instaluje hook i decyduje o wyjątkach) oraz pipeline CI, który skanuje całe repozytorium i podejmuje decyzję
na podstawie kodu wyjścia.

Podstawowy sposób działania:

- hook `pre-commit` pobiera listę plików z indeksu Git i czyta ich treść z indeksu (`git show :ścieżka`),
  a nie z dysku — inaczej sekret dodany do indeksu i usunięty tylko z dysku przeszedłby do commita;
- pliki binarne i większe niż 1 MiB są pomijane, ale z ostrzeżeniem;
- każda linia jest sprawdzana siedmioma regułami: pięć reguł „dostawców” (AWS, GitHub, Slack, Stripe, klucz
  prywatny PEM) i dwie ogólne (przypisanie hasła w kodzie oraz ciąg o wysokiej entropii Shannona);
- polityka nadaje werdykt: klucz dostawcy blokuje commit, reguły ogólne domyślnie tylko ostrzegają
  (z opcją `--strict` też blokują); wyjątki zapisuje się w pliku baseline z obowiązkowym uzasadnieniem,
  a w pliku trafia tylko skrót (fingerprint) sekretu;
- wynik jest wypisywany z zamaskowanym sekretem (np. `AKIA…(20 znaków)`) i instrukcją naprawy;
- kod wyjścia: 0 — brak znalezisk lub same ostrzeżenia, 1 — commit zablokowany, 2 — błąd narzędzia.

Ostatni punkt jest decyzją projektową: narzędzie działa w trybie fail-closed, czyli każdy błąd (brak gita,
zła konfiguracja, nieobsłużony wyjątek) też blokuje commit. Komendy CLI to `scan`, `baseline accept`,
`baseline audit` i `install-hook`.

## 2. Wymagania jakościowe

Wymagania oparłem na modelu ISO/IEC 25010:2023. Nie wszystkie dziewięć cech jest tu równie ważnych, więc
najpierw ustaliłem priorytety. Najwyższy mają: przydatność funkcjonalna (narzędzie ma wykrywać sekrety),
bezpieczeństwo (narzędzie przetwarza sekrety i samo nie może ich ujawniać), zdolność interakcji (fałszywe
alarmy i niejasne komunikaty skłaniają ludzi do obchodzenia hooka) oraz niezawodność (awaria nie może
przepuścić commita). Średni priorytet mają wydajność, utrzymywalność i kompatybilność. Niski — elastyczność
(jedyna potrzeba to łatwe dodanie reguły, co obejmuje wymaganie utrzymywalności) i bezpieczeństwo funkcjonalne
(Safety), bo narzędzie nie steruje niczym w świecie fizycznym.

Z tego wynika osiem wymagań:

- REQ-01 (przydatność funkcjonalna): narzędzie wykrywa sekrety obsługiwanych typów;
- REQ-02 (zdolność interakcji): fałszywych alarmów jest mało;
- REQ-03 (bezpieczeństwo): narzędzie nie ujawnia sekretu w wyjściu tekstowym, JSON ani w pliku baseline;
- REQ-04 (wydajność): commit nie jest odczuwalnie wolniejszy, a złośliwe wejście nie zawiesza skanu;
- REQ-05 (niezawodność): nietypowe dane nie powodują awarii, a każdy błąd kończy się kodem 2;
- REQ-06 (zdolność interakcji): komunikat wystarcza, żeby naprawić problem bez czytania dokumentacji;
- REQ-07 (utrzymywalność): reguły są w jednym module, kod jest prosty, a testy faktycznie wykrywają błędy;
- REQ-08 (kompatybilność): Python 3.11+, macOS i Linux, pliki z CRLF, BOM i w kodowaniu cp1250.

Najważniejszy kompromis dotyczy wykrywalności i fałszywych alarmów — podobnie jak FAR/FRR w przykładzie
z zajęć. Przepuszczony sekret jest kosztowny, ale zbyt wiele alarmów sprawia, że programiści używają
`--no-verify`, a wtedy narzędzie nie chroni wcale. Dlatego reguły dostawców (bardzo precyzyjne) blokują,
a heurystyki tylko ostrzegają. Drugi kompromis to fail-closed kosztem wygody: błąd narzędzia na chwilę
blokuje pracę, ale to mniejszy koszt niż ciche przepuszczenie sekretu. Trzeci: znacznik `commitseal:ignore`
w linii działa tylko dla reguł ogólnych; wyjątek dla klucza dostawcy wymaga wpisu w baseline z uzasadnieniem.
Świadomie zaakceptowałem też ryzyko, że sekret zapisany wyłącznie cyframi szesnastkowymi nie zostanie
wykryty — bez tego wykluczenia każdy hash git czy sha256 byłby alarmem.

## 3. Kryteria akceptacji

Każde wymaganie ma mierzalne kryterium. Norma ISO/IEC 25023 podaje miary, ale progi ustala projekt.
Recall to TP/(TP+FN), czyli odsetek wykrytych sekretów, a FPR to FP/(FP+TN), czyli odsetek fałszywych
alarmów na danych bez sekretów. Tabela pokazuje kryteria razem z wynikiem końcowym (dowody w
[docs/wyniki_surowe/](docs/wyniki_surowe/)).

| Wymaganie | Kryterium akceptacji | Wynik | Status |
|---|---|---|---|
| REQ-01 | recall reguł dostawców = 100%, recall całkowity ≥ 95% (≥ 300 przykładów pozytywnych) | 100% i 95,67% | PASS |
| REQ-02 | FPR ≤ 2% (≥ 800 przykładów negatywnych w ≥ 8 kategoriach) | 0,00% (w 1. przebiegu 9,70%) | PASS |
| REQ-03 | 0 przypadków ujawnienia więcej niż 4 znaków sekretu; ≥ 500 przykładów testów własności | 0 ujawnień | PASS |
| REQ-04 | 2000 plików / ~10 MB ≤ 5 s (mediana z 5); linia 200 000 znaków ≤ 1 s | 1,253 s; najwolniej 0,13 s | PASS |
| REQ-05 | 0 nieobsłużonych wyjątków w ≥ 1000 losowych przykładach; każdy błąd → kod 2 | 0 wyjątków w 1200 | PASS |
| REQ-06 | komunikat zawiera `plik:linia:kolumna`, ID reguły, zamaskowany fragment i instrukcję | testy formatu przechodzą | PASS |
| REQ-07 | Ruff bez błędów, złożoność ≤ 10, mutation score ≥ 80% (pokrycie ≥ 85% tylko pomocniczo) | 0 błędów, 22/22, 97% | PASS |
| REQ-08 | Python 3.11+, macOS i Linux (zielone CI), CRLF/BOM/cp1250 | macOS + 3.12 i kodowania: tak; Linux/3.11: CI nieuruchomione | częściowo |

Pokrycie kodu jest tylko wskazówką, bo samo wykonanie linii nie oznacza, że test sprawdza wynik. Dlatego
główną miarą jakości testów jest wynik testowania mutacyjnego.

## 4. Rejestr ryzyk

Ryzyko oceniłem jako iloczyn prawdopodobieństwa (P) i skutku (I) w skali 1–5. Progi: 1–5 niskie,
6–12 średnie, 15–25 wysokie. Źródła ryzyk podałem według podziału Sommerville’a.

| ID | Ryzyko | Źródło | P | I | Score | Reakcja |
|---|---|---|---|---|---|---|
| R3 | za dużo fałszywych alarmów, więc programiści obchodzą hook | ludzie | 4 | 4 | 16 | Mitigate: ostrzeżenia zamiast blokad, wykluczenia |
| R2 | narzędzie wypisuje pełny sekret do terminala lub logów CI | technologia | 3 | 5 | 15 | Mitigate: maskowanie wszędzie |
| R7 | sekret jest już w historii Gita | organizacja | 3 | 5 | 15 | Accept + Transfer: rotacja klucza, skan po stronie platformy |
| R4 | skan dysku zamiast indeksu przepuszcza sekret | technologia | 3 | 4 | 12 | Mitigate: odczyt z indeksu |
| R8 | obejście hooka przez `--no-verify` | ludzie | 3 | 4 | 12 | Accept + Mitigate: skan w CI |
| R1 | prawdziwy klucz dostawcy nie zostaje wykryty | technologia | 2 | 5 | 10 | Mitigate: testy reguł, korpus |
| R6 | awaria narzędzia przepuszcza commit (fail-open) | wymagania | 2 | 5 | 10 | Avoid: fail-closed |
| R10 | sekret trafia do pliku baseline | technologia | 2 | 5 | 10 | Avoid: tylko fingerprint |
| R13 | za duży zakres na termin | estymacja | 3 | 3 | 9 | Mitigate: praca etapami |
| R5 | ReDoS lub bardzo długa linia zawiesza commit | technologia | 2 | 4 | 8 | Mitigate: wzorce liniowe, testy wydajności |
| R11 | fałszywe klucze w testach blokują push lub własny skan | narzędzia | 4 | 2 | 8 | Avoid: generowanie kluczy w runtime |
| R9 | pliki > 1 MiB są pomijane | technologia | 2 | 3 | 6 | Accept: ostrzeżenie w wyniku |
| R12 | kodowanie, CRLF lub BOM psują numery linii | technologia | 3 | 2 | 6 | Mitigate: testy klas równoważności |

Na macierzy 5×5 w strefie wysokiej leżą R3, R2 i R7; najwięcej testów przypadło więc maskowaniu i fałszywym
alarmom, a R7 świadomie wyłączyłem z zakresu. Przy R8 trzeba pamiętać, że skan w CI uruchamia tę samą logikę
co hook. To redundancja bez różnorodności (jak w Ariane 5): chroni przed `--no-verify`, ale nie przed błędem
w samych regułach.

## 5. Plan testów

Zakres obejmował reguły, entropię, wykluczenia, obsługę plików, maskowanie, politykę, baseline, integrację
z Gitem, CLI i konfigurację. Poza zakresem zostały: skan historii Gita, weryfikacja kluczy u dostawców
(wymagałaby sieci i prawdziwych kluczy), Windows oraz badania z prawdziwymi użytkownikami.

Zaplanowałem cztery poziomy testów: jednostkowe, integracyjne z prawdziwym gitem w katalogu tymczasowym,
systemowe (całe CLI i kody wyjścia) oraz E2E, czyli prawdziwy `git commit` z zainstalowanym hookiem.
Przypadki projektowałem technikami z zajęć:

- klasy równoważności, np. poprawny klucz, klucz z małymi literami, klucz wklejony w dłuższe słowo,
  placeholdery typu `${DB_PASSWORD}` lub `changeme`;
- wartości brzegowe: entropia 3,99 / 4,00 / 4,01, długość tokenu 19 / 20 / 21, długość hasła 7 / 8 / 9,
  bajt NUL na pozycji 8191 / 8192, rozmiar pliku 1 048 576 / 1 048 577 B;
- tablicę decyzyjną polityki (siedem wierszy TD1–TD7: typ reguły, baseline, znacznik, `--strict`);
- przejścia stanów znaleziska (NOWE, ZAAKCEPTOWANE, NIEAKTUALNE, sześć przejść ST1–ST6).

Testy niefunkcjonalne to testy własności w Hypothesis, testy wydajności (marker `perf`), ewaluacja na
syntetycznym korpusie, benchmark, testowanie mutacyjne oraz analiza statyczna (Ruff, Bandit). Fałszywe
sekrety generuje moduł `tests/helpers/fake_secrets.py` z ustalonym ziarnem, więc wyniki są powtarzalne.
Do testów błędów użyłem Mocka (podmieniony runner gita) i monkeypatch (zmienne środowiskowe, wyjątek
w funkcji skanującej). Szczegółowo opisałem 21 przypadków testowych w formacie z zajęć:
[docs/przypadki_testowe.md](docs/przypadki_testowe.md).

Kryterium wejścia: zatwierdzone wymagania i plan oraz gotowe środowisko. Kryterium wyjścia: wszystkie
kryteria akceptacji ocenione z dowodem, testy zielone, brak otwartych defektów krytycznych i opisane ryzyka
resztkowe. Decyzja GO wymaga zaliczenia wymagań o najwyższym priorytecie (REQ-01, 02, 03, 05). Regresja
to pełny zestaw testów uruchamiany przed każdym commitem i w CI (`.github/workflows/tests.yml`: Ubuntu
z Pythonem 3.11 i 3.12 oraz macOS z 3.12). Testów wydajności nie ma w CI, bo czasy na współdzielonych
runnerach są niestabilne i dawałyby testy flaky.

## 6. Realizacja i wyniki testów

Zestaw automatyczny to 147 funkcji testowych (338 przypadków po parametryzacji) i wszystkie przechodzą.
Obejmuje testy jednostkowe, integracyjne z prawdziwym gitem, E2E, testy własności i scenariusze BDD tablicy
decyzyjnej (pytest-bdd, wywołujące prawdziwe CLI). Osobno jest 5 testów wydajności, uruchamianych lokalnie.
Pokrycie gałęzi wynosi 97%, Ruff i Bandit nie zgłaszają problemów.

Ewaluację przeprowadziłem na syntetycznym korpusie 300 przykładów z sekretami i 1000 bez sekretów
(10 kategorii). Pierwszy przebieg nie spełnił REQ-02 (FPR 9,70%), a po dwóch poprawkach FPR spadł
do 0,00% przy niezmienionym recall 95,67%.

Testy własności w Hypothesis sprawdziły łącznie 2900 losowych przykładów (m.in. że skaner nie rzuca wyjątków
i że maska nie ujawnia sekretu) i nie znalazły błędu. Testowanie mutacyjne na 22 ręcznie przygotowanych
mutantach dało w pierwszym przebiegu 20/22. Dwa ocalałe mutanty wskazały brakujące testy; po ich dopisaniu
wynik to 22/22. Benchmark 2000 plików (10,24 MB) trwał w medianie 1,253 s (Apple M5 Pro, Python 3.12),
a najdłuższa patologiczna linia — 0,13 s.

W trakcie pracy zarejestrowałem cztery prawdziwe defekty, wszystkie naprawione:

- D-01: blok klucza prywatnego był raportowany cztery razy, bo linie jego treści wyglądały jak losowe tokeny;
- D-02: identyfikator UUID sklejony z sąsiednimi znakami (np. `request_id=…`) dawał fałszywe alarmy — 45 z 97;
- D-03: długie identyfikatory, adresy URL i ścieżki plików miały wysoką entropię — pozostałe 52 alarmy;
  poprawka (filtr tokenów zbudowanych ze słów) ma koszt opisany w dzienniku;
- D-04: skrypt testowania mutacyjnego nie kopiował katalogu ze scenariuszami BDD.

Szczegóły, przyczyny i hashe commitów są w [docs/dziennik_defektow.md](docs/dziennik_defektow.md).

Decyzja: GO warunkowe. Wymagania o najwyższym priorytecie są spełnione, nie ma otwartych defektów,
a ryzyka resztkowe są opisane niżej. Jedno kryterium (REQ-08) nie jest ocenione w całości, bo pipeline CI
na Linuksie i Pythonie 3.11 nie został jeszcze uruchomiony. Warunkiem pełnego GO jest jego zielony przebieg;
czerwony oznacza NO-GO do czasu poprawki.

## 7. Wnioski

Narzędzie spełnia siedem z ośmiu kryteriów akceptacji, a ósme częściowo. Recall całkowity (95,67%) jest
tylko nieznacznie powyżej progu. Najbardziej wartościowe okazało się mierzenie, a nie samo pisanie testów:
testy jednostkowe przechodziły, a dopiero pomiar na korpusie pokazał prawie 10% fałszywych alarmów. Analiza
przyczyn, poprawki i ponowny pomiar to pełny cykl poprawy jakości. Podobnie testowanie mutacyjne wskazało
miejsca, w których testy wykonywały kod, ale nie sprawdzały wyniku — mimo wysokiego pokrycia.

Najbardziej ryzykowne obszary:

- fałszywe alarmy (R3): wynik FPR 0% uzyskałem na tym samym korpusie, z którego wyprowadziłem poprawki,
  więc jest częściowo przeuczony; na surowych logach testów skaner nadal zgłasza kilka ostrzeżeń;
- koszt poprawki D-03: filtr słów ukrywa około 16–19% losowych sekretów złożonych tylko z małych (albo tylko
  z wielkich) liter i cyfr;
- reguła haseł nie wykrywa form `DB_PASSWORD="…"` i `"password": "…"` (13 przeoczeń w korpusie) ani sekretów
  zapisanych samymi cyframi szesnastkowymi;
- sekret w historii Gita (R7) oraz obejście przez `--no-verify` (R8) przy braku różnorodności w CI.

Co można poprawić: skan historii Gita, weryfikację klucza u dostawcy (w testach z Mockiem), hook po stronie
serwera, eksport wyników w formacie SARIF, drugie, niezależne narzędzie w CI (różnorodność zamiast
redundancji), lepszy wzorzec haseł oraz wsparcie Windows.

Czego testy nie dowodzą: przeprowadziłem weryfikację (zgodność ze specyfikacją), a nie walidację. Nie badałem
prawdziwych użytkowników, więc nie wiem, czy komunikaty rzeczywiście zmniejszają obchodzenie hooka.
Korpus jest syntetyczny, a wyniki na prawdziwych repozytoriach mogą być gorsze.
