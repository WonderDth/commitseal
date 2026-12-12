# CommitSeal: zarządzanie jakością narzędzia blokującego wycieki sekretów

Projekt zaliczeniowy z przedmiotu Zarządzanie jakością (Uniwersytet Łódzki, WFiIS, semestr zimowy 2026/2027).
Wymagania, ryzyka i plan testów napisałem przed kodem, co widać w historii commitów. Przypadki testowe są w
[docs/przypadki_testowe.md](docs/przypadki_testowe.md), dziennik defektów w
[docs/dziennik_defektow.md](docs/dziennik_defektow.md), surowe wyniki pomiarów w
[docs/wyniki_surowe/](docs/wyniki_surowe/), a krótka mapa testów w [TESTY_PRZEWODNIK_PL.md](TESTY_PRZEWODNIK_PL.md).

Uruchomienie (Python 3.11 lub nowszy):

```bash
python3 -m venv .venv && source .venv/bin/activate && python -m pip install -r requirements.txt
python -m pytest -q
python -m commitseal scan .
```

To narzędzie demonstracyjne i nie zastąpi profesjonalnego skanera sekretów. Klucze w testach są fałszywe
i powstają dopiero podczas testów.

## 1. Opis systemu

CommitSeal to narzędzie wiersza poleceń w Pythonie, które blokuje commit w Git, jeśli w zmienianych plikach
jest sekret: klucz API, token, klucz prywatny albo hasło wpisane w kod. Sekret trzeba zatrzymać przed
commitem, bo usunięcie go z historii jest kłopotliwe, a po wycieku klucz i tak trzeba unieważnić.

Programista spotyka narzędzie przy każdym `git commit`, bo wtedy uruchamia się hook. Tech lead albo
maintainer instaluje hook i decyduje o wyjątkach, a pipeline CI skanuje całe repozytorium i rozstrzyga na
podstawie kodu wyjścia.

Skan przebiega tak:

- Hook `pre-commit` bierze listę plików z indeksu Git i czyta ich treść również z indeksu (`git show :ścieżka`).
  Gdyby czytał z dysku, sekret dodany do indeksu i potem usunięty tylko z dysku trafiłby do commita.
- Pliki binarne i większe niż 1 MiB są pomijane z ostrzeżeniem.
- Każdą linię sprawdza siedem reguł. Pięć dotyczy konkretnych dostawców (AWS, GitHub, Slack, Stripe, klucz
  prywatny PEM), a dwie są ogólne: przypisanie hasła w kodzie i ciąg o wysokiej entropii Shannona.
- Klucz dostawcy blokuje commit, a reguły ogólne domyślnie tylko ostrzegają (z opcją `--strict` też
  blokują). Wyjątki trafiają do pliku baseline z uzasadnieniem i zapisuje się tam tylko skrót sekretu
  (fingerprint).
- Znaleziska są wypisywane z zamaskowanym sekretem (np. `AKIA…(20 znaków)`) i podpowiedzią, co zrobić.
- Kod wyjścia 0 oznacza brak znalezisk albo same ostrzeżenia, 1 zablokowany commit, a 2 błąd narzędzia.

Narzędzie działa w trybie fail-closed, więc każdy błąd (brak gita, zła konfiguracja, nieobsłużony wyjątek)
też blokuje commit. Dostępne komendy to `scan`, `baseline accept`,
`baseline audit` i `install-hook`.

## 2. Wymagania jakościowe

Za podstawę przyjąłem model ISO/IEC 25010:2023. Jego dziewięć cech nie jest tu równie ważnych, więc
zacząłem od priorytetów. Najważniejsza jest przydatność funkcjonalna, bo narzędzie ma wykrywać sekrety.
Równie ważne jest bezpieczeństwo. Narzędzie przetwarza sekrety, więc samo nie może ich ujawniać. Wysoki
priorytet dostała też zdolność interakcji, bo przy fałszywych alarmach ludzie obchodzą hook. To samo dotyczy
niezawodności, ponieważ awaria nie może przepuścić commita. Wydajność, utrzymywalność i kompatybilność mają
priorytet średni. Elastyczność ma niski. Jedyna potrzeba w tym obszarze to łatwe dodanie reguły, a to obejmuje
już utrzymywalność. Niski priorytet ma też bezpieczeństwo funkcjonalne (Safety), bo narzędzie nie steruje
niczym w świecie fizycznym.

Na tej podstawie sformułowałem osiem wymagań:

- REQ-01 (przydatność funkcjonalna): wykrywanie sekretów obsługiwanych typów
- REQ-02 (zdolność interakcji): mało fałszywych alarmów
- REQ-03 (bezpieczeństwo): sekret nie pojawia się w wyjściu tekstowym, w JSON ani w pliku baseline
- REQ-04 (wydajność): commit nie zwalnia odczuwalnie, a złośliwe wejście nie zawiesza skanu
- REQ-05 (niezawodność): nietypowe dane nie powodują awarii, a każdy błąd kończy się kodem 2
- REQ-06 (zdolność interakcji): sam komunikat wystarcza, żeby naprawić problem bez zaglądania do dokumentacji
- REQ-07 (utrzymywalność): reguły w jednym module, prosty kod i testy, które wyłapują błędy
- REQ-08 (kompatybilność): Python 3.11+, macOS i Linux, pliki z CRLF, BOM i w kodowaniu cp1250

Najtrudniej było wyważyć wykrywalność i liczbę fałszywych alarmów, czyli ten sam dylemat co przy FAR
i FRR. Przepuszczony sekret dużo kosztuje, ale przy nadmiarze alarmów programiści sięgają po `--no-verify`
i narzędzie nic już nie chroni. Dlatego blokują tylko precyzyjne reguły dostawców, a heurystyki ostrzegają.
Fail-closed jest mniej wygodny, bo przy błędzie praca na chwilę staje, ale to mniejsze zło niż ciche
przepuszczenie sekretu. Z podobnego powodu znacznik `commitseal:ignore` w linii działa
tylko dla reguł ogólnych, a wyjątek dla klucza dostawcy wymaga wpisu w baseline z uzasadnieniem. Jedno ryzyko
zaakceptowałem świadomie: sekret zapisany wyłącznie cyframi szesnastkowymi nie zostanie wykryty. Bez tego
wykluczenia alarm wywoływałby każdy hash z gita czy sha256.

## 3. Kryteria akceptacji

Każde wymaganie ma mierzalne kryterium. Norma ISO/IEC 25023 podaje miary, a progi ustaliłem sam. Recall
to TP/(TP+FN), czyli odsetek wykrytych sekretów, a FPR to FP/(FP+TN), czyli odsetek fałszywych alarmów
na danych bez sekretów. Dowody do tabeli są w [docs/wyniki_surowe/](docs/wyniki_surowe/).

| Wymaganie | Kryterium akceptacji | Wynik | Status |
|---|---|---|---|
| REQ-01 | recall reguł dostawców = 100%, recall całkowity ≥ 95% (≥ 300 przykładów pozytywnych) | 100% i 95,67% | PASS |
| REQ-02 | FPR ≤ 2% (≥ 800 przykładów negatywnych w ≥ 8 kategoriach) | 0,00% (w 1. przebiegu 9,70%) | PASS |
| REQ-03 | 0 przypadków ujawnienia więcej niż 4 znaków sekretu; ≥ 500 przykładów testów własności | 0 ujawnień | PASS |
| REQ-04 | 2000 plików / ~10 MB ≤ 5 s (mediana z 5); linia 200 000 znaków ≤ 1 s | 1,253 s; najwolniej 0,13 s | PASS |
| REQ-05 | 0 nieobsłużonych wyjątków w ≥ 1000 losowych przykładach; każdy błąd kończy się kodem 2 | 0 wyjątków w 1200 | PASS |
| REQ-06 | komunikat zawiera `plik:linia:kolumna`, ID reguły, zamaskowany fragment i instrukcję | testy formatu przechodzą | PASS |
| REQ-07 | Ruff bez błędów, złożoność ≤ 10, mutation score ≥ 80% (pokrycie ≥ 85% tylko pomocniczo) | 0 błędów, 22/22, 97% | PASS |
| REQ-08 | Python 3.11+, macOS i Linux (zielone CI), CRLF/BOM/cp1250 | macOS + 3.12 i kodowania: tak; Linux/3.11: CI nieuruchomione | częściowo |

Pokrycie kodu traktuję tylko jako wskazówkę. To, że linia się wykonała, nie znaczy jeszcze, że test sprawdził
wynik, dlatego jakość testów oceniałem głównie testowaniem mutacyjnym.

## 4. Rejestr ryzyk

Każde ryzyko oceniłem jako iloczyn prawdopodobieństwa (P) i skutku (I) w skali 1-5. Wynik od 1 do 5 to
ryzyko niskie, od 6 do 12 średnie, a od 15 do 25 wysokie. Źródła ryzyk przypisałem według podziału
Sommerville'a.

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

W strefie wysokiej macierzy 5×5 są R3, R2 i R7, dlatego najwięcej testów dotyczy maskowania i fałszywych
alarmów, a R7 celowo zostawiłem poza zakresem. Skan w CI (R8) uruchamia tę samą logikę co hook, więc chroni
przed `--no-verify`, ale błąd w regułach przejdzie przez obie warstwy. To redundancja bez różnorodności, jak
w Ariane 5.

## 5. Plan testów

Testami objąłem reguły, entropię, wykluczenia, obsługę plików, maskowanie, politykę, baseline, integrację
z Gitem, CLI i konfigurację. Poza zakresem zostawiłem skan historii Gita, weryfikację kluczy u dostawców
(potrzebna byłaby sieć i prawdziwe klucze), system Windows oraz badania z prawdziwymi użytkownikami.

Testy mają cztery poziomy: jednostkowe, integracyjne z prawdziwym gitem w katalogu tymczasowym, systemowe
(całe CLI i kody wyjścia) oraz E2E, czyli prawdziwy `git commit` z zainstalowanym hookiem. Przypadki projektowałem technikami z zajęć:

- Klasy równoważności, np. poprawny klucz, klucz pisany małymi literami, klucz wklejony w dłuższe słowo albo
  placeholdery typu `${DB_PASSWORD}` lub `changeme`.
- Wartości brzegowe: entropia 3,99 / 4,00 / 4,01, długość tokenu 19 / 20 / 21, długość hasła 7 / 8 / 9,
  bajt NUL na pozycji 8191 / 8192 i rozmiar pliku 1 048 576 / 1 048 577 B.
- Tablica decyzyjna polityki: TD1-TD7 (typ reguły, baseline, znacznik, `--strict`).
- Przejścia stanów NOWE, ZAAKCEPTOWANE, NIEAKTUALNE: ST1-ST6.

Część niefunkcjonalna to Hypothesis, testy wydajności (marker `perf`), korpus, benchmark, testowanie
mutacyjne oraz Ruff i Bandit. Fałszywe sekrety tworzy `tests/helpers/fake_secrets.py` ze stałym ziarnem,
więc wyniki da się powtórzyć.
Błędy symulowałem Mockiem (podmieniony runner gita) i monkeypatchem (zmienne środowiskowe, wyjątek w funkcji
skanującej). 21 przypadków testowych opisałem w ustalonym formacie w
[docs/przypadki_testowe.md](docs/przypadki_testowe.md).

Kryterium wejścia to zatwierdzone wymagania i plan oraz gotowe środowisko. Kryterium wyjścia: każde
kryterium akceptacji ocenione z dowodem, zielone testy, brak otwartych defektów krytycznych i opisane ryzyka
resztkowe. Decyzja GO wymaga zaliczenia wymagań
o najwyższym priorytecie (REQ-01, 02, 03, 05). Jako regresję uruchamiam pełny zestaw testów przed każdym
commitem i w CI (`.github/workflows/tests.yml`: Ubuntu z Pythonem 3.11 i 3.12 oraz macOS z 3.12). Testy
wydajności nie trafiły do CI, bo czasy na współdzielonych runnerach skaczą i testy byłyby flaky.

## 6. Realizacja i wyniki testów

W zestawie automatycznym jest 147 funkcji testowych (338 przypadków po parametryzacji) i wszystkie przechodzą.
Są wśród nich testy jednostkowe, integracyjne z gitem, E2E, testy własności i scenariusze BDD tablicy
decyzyjnej (pytest-bdd, prawdziwe CLI). Osobno mam 5 testów wydajności uruchamianych lokalnie. Pokrycie gałęzi
wynosi 97%, a Ruff i Bandit nie zgłaszają problemów.

Syntetyczny korpus miał 300 przykładów z sekretami i 1000 bez sekretów w 10 kategoriach. W pierwszym
przebiegu FPR wyniósł 9,70%, więc REQ-02 nie przeszło. Po dwóch poprawkach spadł do 0,00%, a recall został
na poziomie 95,67%.

Na 2900 losowych przykładach z Hypothesis sprawdzałem m.in., czy skaner nie rzuca wyjątków i czy maska nie
ujawnia sekretu, i nie wyszedł żaden błąd. Z 22 ręcznie przygotowanych mutantów testy zabiły w pierwszym
przebiegu 20 (20/22). Dwa ocalałe wskazały brakujące testy, a po ich dopisaniu wynik to 22/22. Benchmark na 2000 plikach
(10,24 MB) trwał w medianie 1,253 s na moim MacBooku (Python 3.12), a najdłuższa patologiczna linia zajęła 0,13 s.

Podczas pracy trafiłem na cztery prawdziwe defekty i wszystkie poprawiłem:

- D-01: blok klucza prywatnego był zgłaszany cztery razy, bo linie z jego treścią wyglądały jak losowe tokeny.
- D-02: UUID sklejony z sąsiednimi znakami (np. `request_id=…`) dawał fałszywe alarmy, 45 z 97.
- D-03: pozostałe 52 alarmy dotyczyły długich identyfikatorów, adresów URL i ścieżek plików o wysokiej
  entropii. Poprawka, czyli filtr tokenów zbudowanych ze słów, ma swój koszt, który opisałem w dzienniku.
- D-04: skrypt mutantów nie kopiował scenariuszy BDD.

Szczegóły i hashe commitów są w [docs/dziennik_defektow.md](docs/dziennik_defektow.md).

Decyzja to GO warunkowe. Wymagania o najwyższym priorytecie są spełnione, otwartych defektów nie ma,
a ryzyka resztkowe opisuję niżej. W pełni nie oceniłem tylko REQ-08, bo pipeline CI na Linuksie i Pythonie
3.11 jeszcze się nie uruchomił. Pełne GO będzie po jego zielonym przebiegu, a czerwony oznacza NO-GO do czasu
poprawki.

## 7. Wnioski

Narzędzie spełnia siedem z ośmiu kryteriów akceptacji, a ósme częściowo. Recall całkowity (95,67%) jest
tylko trochę powyżej progu. Najwięcej dały mi pomiary: testy jednostkowe przechodziły, a dopiero korpus pokazał
prawie 10% fałszywych alarmów, więc przeszedłem od pomiaru przez analizę przyczyn i poprawki do ponownego
pomiaru. Testowanie mutacyjne też, mimo wysokiego pokrycia, wskazało testy, które wykonywały kod, ale nie
sprawdzały wyniku.

Najbardziej ryzykowne obszary:

- Fałszywe alarmy (R3). FPR 0% wyszedł na tym samym korpusie, na podstawie którego robiłem poprawki, więc
  wynik jest częściowo przeuczony. Na surowych logach testów skaner wciąż zgłasza kilka ostrzeżeń.
- Koszt poprawki D-03: filtr słów ukrywa około 16-19% losowych sekretów, które składają się tylko z małych
  albo tylko z wielkich liter i cyfr.
- Reguła haseł, która nie wykrywa zapisów `DB_PASSWORD="…"` i `"password": "…"` (13 przeoczeń w korpusie)
  ani sekretów zapisanych samymi cyframi szesnastkowymi.
- Sekret w historii Gita (R7) i obejście przez `--no-verify` (R8).

W kolejnej wersji dodałbym skan historii Gita, weryfikację klucza u dostawcy (w testach z Mockiem), hook po
stronie serwera, eksport do SARIF, drugie niezależne narzędzie w CI (dla różnorodności, nie samej
redundancji), lepszy wzorzec haseł i wsparcie Windows.

Testy nie dowodzą wszystkiego. Zrobiłem weryfikację (zgodność ze specyfikacją), a nie walidację: nie badałem
prawdziwych użytkowników, więc nie wiem, czy komunikaty naprawdę zmniejszają obchodzenie hooka. Korpus jest
syntetyczny i na prawdziwych repozytoriach wyniki mogą wyjść gorsze.
