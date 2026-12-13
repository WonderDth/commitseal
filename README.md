# CommitSeal: zarządzanie jakością narzędzia blokującego wycieki sekretów

Projekt zaliczeniowy z przedmiotu Zarządzanie jakością (Uniwersytet Łódzki, WFiIS, semestr zimowy 2026/2027).
Wymagania, ryzyka i plan testów napisałem przed kodem. Przypadki testowe są w
[docs/przypadki_testowe.md](docs/przypadki_testowe.md), dziennik defektów w
[docs/dziennik_defektow.md](docs/dziennik_defektow.md), surowe wyniki pomiarów w
[docs/wyniki_surowe/](docs/wyniki_surowe/), a krótka mapa testów w [TESTY_PRZEWODNIK.md](TESTY_PRZEWODNIK.md).

Uruchomienie (Python 3.11 lub nowszy):

```bash
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt -r requirements-optional.txt
python -m pytest -q
python -m commitseal scan .
python -m commitseal install-hook
```

Na Windows (PowerShell) potrzebny jest Python 3.11+ i zainstalowany git:

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
py -m pip install -r requirements.txt -r requirements-optional.txt
py -m pytest -q
py -m commitseal scan .
py -m commitseal install-hook
```

W CI na Windows z Pythonem 3.11 przechodzą wszystkie testy z zestawu CI (pierwszy przebieg wykrył błąd
dekodowania w teście, już poprawiony); hooka w konsoli Windows nie sprawdzałem ręcznie.

To narzędzie demonstracyjne i nie zastąpi profesjonalnego skanera sekretów.

## 1. Opis systemu

CommitSeal to narzędzie wiersza poleceń w Pythonie, które blokuje commit w Git, jeśli w zmienianych plikach
jest sekret: klucz API, token, klucz prywatny albo hasło wpisane w kod. Usunięcie sekretu z historii jest
kłopotliwe, więc lepiej zatrzymać go przed commitem.

Korzystają z niego programista (hook przy każdym `git commit`), tech lead, który decyduje o wyjątkach,
oraz pipeline CI. Skan przebiega tak:

- Hook `pre-commit` czyta pliki z indeksu Git (`git show :ścieżka`), bo inaczej sekret usunięty tylko
  z dysku trafiłby do commita.
- Pliki binarne są pomijane (widać je w podsumowaniu), a pliki większe niż 1 MiB pomijane z ostrzeżeniem.
- Każdą linię sprawdza siedem reguł: pięć dla dostawców (AWS, GitHub, Slack, Stripe, klucz PEM) i dwie
  ogólne, czyli przypisanie hasła i ciąg o wysokiej entropii Shannona.
- Klucz dostawcy blokuje commit, a reguły ogólne domyślnie tylko ostrzegają (z opcją `--strict` też
  blokują). Wyjątki trafiają do pliku baseline z uzasadnieniem i zapisuje się tam tylko skrót sekretu.
- Znaleziska są wypisywane z zamaskowanym sekretem (np. `AKIA…(20 znaków)`) i podpowiedzią, co zrobić.
- Kod wyjścia 0 oznacza brak znalezisk albo same ostrzeżenia, 1 zablokowany commit, a 2 błąd narzędzia.
  Narzędzie działa w trybie fail-closed, więc każdy błąd też blokuje commit.

Narzędzie ma cztery komendy: `scan`, `baseline accept`, `baseline audit` i `install-hook`.

## 2. Wymagania jakościowe

Za podstawę przyjąłem model ISO/IEC 25010:2023. Wysoki priorytet dałem przydatności funkcjonalnej, bo
narzędzie ma wykrywać sekrety, bezpieczeństwu, bo samo nie może ich ujawniać, zdolności interakcji, bo przy
fałszywych alarmach ludzie obchodzą hook, i niezawodności, bo awaria nie może przepuścić commita. Wydajność,
utrzymywalność i kompatybilność mają priorytet średni, a elastyczność i Safety niski, bo narzędzie nie
steruje niczym w świecie fizycznym.

Na tej podstawie sformułowałem osiem wymagań:

- REQ-01 (przydatność funkcjonalna): wykrywanie sekretów obsługiwanych typów
- REQ-02 (zdolność interakcji): mało fałszywych alarmów
- REQ-03 (bezpieczeństwo): sekret nie pojawia się w wyjściu tekstowym, w JSON ani w pliku baseline
- REQ-04 (wydajność): bardzo długa albo złośliwa linia nie zawiesza skanu
- REQ-05 (niezawodność): nietypowe dane nie powodują awarii, a każdy błąd kończy się kodem 2
- REQ-06 (zdolność interakcji): sam komunikat wystarcza, żeby naprawić problem
- REQ-07 (utrzymywalność): czysty i prosty kod oraz testy, które sprawdzają reguły biznesowe
- REQ-08 (kompatybilność): Python 3.11+, Linux, macOS i Windows, pliki z CRLF, BOM i w kodowaniu cp1250

Najtrudniej było wyważyć wykrywalność i liczbę fałszywych alarmów, czyli ten sam dylemat co przy FAR
i FRR. Przy nadmiarze alarmów programiści sięgają po `--no-verify`, dlatego blokują tylko precyzyjne reguły
dostawców, a heurystyki ostrzegają. Fail-closed bywa niewygodny, ale to mniejsze zło niż ciche przepuszczenie
sekretu. Świadomie zaakceptowałem, że sekret zapisany samymi cyframi
szesnastkowymi nie zostanie wykryty, bo inaczej alarm wywoływałby każdy hash z gita.

## 3. Kryteria akceptacji

Norma ISO/IEC 25023 podaje miary, a progi ustaliłem sam. Recall to TP/(TP+FN), czyli odsetek wykrytych
sekretów, a FPR to FP/(FP+TN), czyli odsetek fałszywych alarmów. Dla kluczy dostawców wymagam 100%, bo ich
format jest ścisły i każde przeoczenie oznacza błąd reguły. Dla całości wystarczy 95%, bo reguły ogólne są
heurystyką. Próg 2% FPR przyjąłem jako założenie, przy którym ostrzeżenia nie zniechęcają jeszcze do hooka,
a limit 1 s na linię odcina zawieszenie przez ReDoS. Dowody są w [docs/wyniki_surowe/](docs/wyniki_surowe/),
a REQ-08 potwierdzają przebiegi [GitHub Actions](https://github.com/WonderDth/commitseal/actions).

| Wymaganie | Kryterium akceptacji | Wynik | Status |
|---|---|---|---|
| REQ-01 | recall reguł dostawców = 100%, recall całkowity ≥ 95% (≥ 300 przykładów pozytywnych) | 100% i 95,67% | PASS |
| REQ-02 | FPR ≤ 2% (≥ 800 przykładów negatywnych w ≥ 8 kategoriach) | 0,00% (w 1. przebiegu 9,70%) | PASS |
| REQ-03 | 0 przypadków ujawnienia więcej niż 4 znaków sekretu; ≥ 500 przykładów testów własności | 0 ujawnień w 700 przykładach | PASS |
| REQ-04 | linia 200 000 znaków ≤ 1 s, także patologiczna dla wzorca hasła | 0,11 s i 0,03 s | PASS |
| REQ-05 | 0 nieobsłużonych wyjątków w ≥ 1000 losowych przykładach; każdy błąd kończy się kodem 2 | 0 wyjątków w 1000 | PASS |
| REQ-06 | komunikat zawiera `plik:linia:kolumna`, ID reguły, zamaskowany fragment i instrukcję | testy formatu przechodzą | PASS |
| REQ-07 | Ruff bez błędów, złożoność ≤ 10, pokrycie gałęzi ≥ 85% | 0 błędów, 95% | PASS |
| REQ-08 | Python 3.11+, Linux i Windows (CI), macOS (lokalnie), CRLF/BOM/cp1250 | CI na Linuksie i Windows z Pythonem 3.11 oraz lokalnie macOS z 3.12 zielone; kodowania: tak | PASS |

Pokrycie kodu traktuję tylko jako wskazówkę. To, że linia się wykonała, nie znaczy jeszcze, że test sprawdził
wynik, dlatego reguły biznesowe sprawdzam osobno wartościami brzegowymi i tablicą decyzyjną.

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
| R13 | za duży zakres na termin | estymacja | 3 | 3 | 9 | Mitigate: praca w małych krokach |
| R5 | ReDoS lub bardzo długa linia zawiesza commit | technologia | 2 | 4 | 8 | Mitigate: wzorce liniowe, testy wydajności |
| R11 | fałszywe klucze w testach blokują push lub własny skan | narzędzia | 4 | 2 | 8 | Avoid: generowanie kluczy w runtime |
| R9 | pliki > 1 MiB są pomijane | technologia | 2 | 3 | 6 | Accept: ostrzeżenie w wyniku |
| R12 | kodowanie, CRLF lub BOM psują numery linii | technologia | 3 | 2 | 6 | Mitigate: testy klas równoważności |

R3 dostało P = 4, bo reguła entropii z natury łapie hashe i identyfikatory, co potwierdził pierwszy przebieg
korpusu. R2 i R7 mają skutek 5, bo ujawniony klucz trzeba unieważnić, a R2 ma P = 3, bo wypisanie dopasowania
wprost to najprostsza implementacja. W strefie wysokiej macierzy 5×5 są więc R3, R2 i R7, dlatego najwięcej
testów dotyczy maskowania i fałszywych alarmów, a R7 zostawiłem poza zakresem. Skan w CI (R8) chroni przed `--no-verify`, ale uruchamia tę samą
logikę co hook, czyli jest redundancją bez różnorodności, jak w Ariane 5.

## 5. Plan testów

Testami objąłem wszystkie moduły narzędzia i CLI. Poza zakresem zostawiłem skan historii Gita,
weryfikację kluczy u dostawców, ręczne użycie hooka w konsoli Windows oraz badania z prawdziwymi użytkownikami.

Testy mają cztery poziomy. Są to testy jednostkowe, integracyjne z prawdziwym gitem w katalogu
tymczasowym, systemowe (całe CLI i kody wyjścia) oraz jeden test E2E z prawdziwym `git commit` i hookiem.
Przypadki projektowałem technikami z zajęć:

- Klasy równoważności, np. poprawny klucz, klucz małymi literami, placeholdery typu `${DB_PASSWORD}`.
- Wartości brzegowe: entropia 3,99 / 4,00 / 4,01, długość tokenu 19 / 20 / 21, długość hasła 7 / 8 / 9,
  bajt NUL na pozycji 8191 / 8192 i rozmiar pliku 1 048 576 / 1 048 577 B.
- Tablica decyzyjna polityki: TD1-TD7 (typ reguły, baseline, znacznik, `--strict`).
- Przejścia stanów NOWE, ZAAKCEPTOWANE, NIEAKTUALNE: ST1-ST6.

Techniki dobrałem do tego, jak działa narzędzie. Zachowanie zależy od progów, więc sprawdzam wartości
brzegowe. Werdykt zależy od czterech warunków naraz, dlatego jest tablica decyzyjna, a wpis w baseline ma
swój cykl życia, więc testuję przejścia stanów. Na przykład NUL na pozycji 8191 ma dać pominięcie pliku,
a na 8192 normalny skan. Hasło 7-znakowe nie jest zgłaszane, a 8-znakowe tak. Klucz dostawcy ze znacznikiem
`commitseal:ignore` nadal blokuje commit (TD2), bo taki znacznik za łatwo nadużyć.

Do tego dochodzą testy własności w Hypothesis, dwa testy wydajności (marker `perf`), korpus oraz Ruff
i Bandit. Fałszywe sekrety tworzy `tests/helpers/fake_secrets.py` ze stałym ziarnem. Błędy symulowałem
Mockiem (runner gita) i monkeypatchem (zmienne środowiskowe, wyjątek w skanerze), a tablicę decyzyjną
sprawdza też krótki scenariusz BDD. 12 najważniejszych przypadków opisałem w
[docs/przypadki_testowe.md](docs/przypadki_testowe.md).

Testy zaczynam, gdy wymagania i plan są zatwierdzone, a kończę, gdy każde kryterium akceptacji ma ocenę
z dowodem, testy są zielone i nie ma otwartych defektów krytycznych. Decyzja GO wymaga zaliczenia wymagań
o najwyższym priorytecie (REQ-01, 02, 03, 05). Jako regresję uruchamiam pełny zestaw testów przed każdym
commitem i w CI (`.github/workflows/tests.yml`: Linux i Windows z Pythonem 3.11). Testów wydajności nie ma w CI, bo
czasy na współdzielonych runnerach skaczą i testy byłyby flaky.

## 6. Realizacja i wyniki testów

Zestaw ma 74 funkcje testowe (152 przypadki po parametryzacji) i wszystkie przechodzą. W CI działa 72 z nich
(150 przypadków), a 2 testy wydajności uruchamiam lokalnie. Pokrycie gałęzi wynosi 95%, a Ruff i Bandit nie
zgłaszają problemów.

Syntetyczny korpus miał 300 przykładów z sekretami i 1000 bez sekretów w 10 kategoriach. W pierwszym
przebiegu FPR wyniósł 9,70%, więc REQ-02 nie przeszło. Po dwóch poprawkach spadł do 0,00%, a recall został
na poziomie 95,67%.

Hypothesis sprawdził 1000 losowych ciągów bajtów bez wyjątku i 700 przykładów maskowania oraz wyjścia CLI
bez ujawnienia sekretu. Testy wydajności na moim MacBooku (Python 3.12) trwały 0,11 s i 0,03 s, licząc po
trzy pomiary.

Podczas pracy trafiłem na cztery prawdziwe defekty i wszystkie poprawiłem:

- D-01: blok klucza prywatnego był zgłaszany cztery razy, bo linie z jego treścią wyglądały jak losowe tokeny.
- D-02: UUID sklejony z sąsiednimi znakami (np. `request_id=…`) dawał fałszywe alarmy, 45 z 97.
- D-03: pozostałe 52 alarmy dotyczyły długich identyfikatorów, adresów URL i ścieżek plików o wysokiej
  entropii. Poprawka, czyli filtr tokenów zbudowanych ze słów, ma swój koszt opisany w dzienniku.
- D-04: na Pythonie 3.11 `baseline accept` nie widział ścieżki podanej po opcji `--reason`, bo `argparse`
  w tej wersji inaczej przypisuje argumenty pozycyjne. Wykrył to dopiero CI, bo lokalnie na 3.12 testy przechodziły.

Szczegóły i hashe commitów są w [docs/dziennik_defektow.md](docs/dziennik_defektow.md).

Decyzja to GO. Wszystkie kryteria akceptacji są spełnione i nie ma otwartych defektów, a REQ-08 potwierdził
zielony przebieg CI na Linuksie i Windows z Pythonem 3.11 (lokalnie testuję na macOS z Pythonem 3.12).

## 7. Wnioski

Narzędzie spełnia wszystkie osiem kryteriów akceptacji. Recall całkowity (95,67%) jest
tylko trochę powyżej progu. Najwięcej dały mi pomiary, bo testy jednostkowe przechodziły, a dopiero korpus
pokazał prawie 10% fałszywych alarmów. CI wykrył też błąd zależny od wersji Pythona (D-04), którego
lokalnie nie było widać.

Najbardziej ryzykowne obszary:

- Fałszywe alarmy (R3). FPR 0% wyszedł na tym samym korpusie, na podstawie którego robiłem poprawki, więc
  wynik jest częściowo przeuczony.
- Koszt poprawki D-03: filtr słów może ukryć część losowych sekretów złożonych tylko z małych albo tylko
  z wielkich liter i cyfr.
- Reguła haseł, która nie wykrywa zapisów `DB_PASSWORD="…"` i `"password": "…"` (13 przeoczeń w korpusie)
  ani sekretów zapisanych samymi cyframi szesnastkowymi.
- Historia Gita (R7) i `--no-verify` (R8).

W kolejnej wersji dodałbym skan historii Gita (R7), hook po stronie serwera przeciw `--no-verify` (R8),
drugie niezależne narzędzie w CI dla różnorodności i wzorzec haseł obejmujący `DB_PASSWORD` i JSON.

Zrobiłem weryfikację (zgodność z wymaganiami), a nie walidację, bo nie badałem prawdziwych użytkowników.
Korpus jest syntetyczny, więc na prawdziwych repozytoriach wyniki mogą wyjść gorsze.
