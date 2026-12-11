# Wymagania jakościowe i kryteria akceptacji (szczegóły)

> Część raportu CommitSeal przeniesiona z `README.md` w ETAPIE 8 (README ma być krótki). Dokumentacja planistyczna — powstała **przed implementacją** (commit `cf5f29a`).
> Powrót: [README.md](../README.md).

## Priorytety cech jakości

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

## Wymagania jakościowe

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

## Kontrola jakości samych wymagań

| Cecha dobrego wymagania | Jak zapewniona |
|---|---|
| Jednoznaczne | Specyfikacja F1–F10 podaje dokładne wzorce, progi i zachowanie na granicach (np. 1 048 576 B skanowany, 1 048 577 B nie) |
| Kompletne | Każda cecha o priorytecie wysokim/średnim ma co najmniej jedno REQ; tablica decyzyjna F6 pokrywa wszystkie kombinacje warunków |
| Niesprzeczne | Konflikt REQ-01 (recall) vs REQ-02 (FPR) rozwiązany polityką F6 (patrz 2.4) |
| Wykonalne | Rdzeń tylko w bibliotece standardowej; progi sprawdzone pod kątem realizmu na etapie planowania |
| Weryfikowalne | Każde REQ ma liczbowe kryterium akceptacji i metodę pomiaru (sekcja 3) |
| Atomowe | Jedno REQ = jedna cecha jakości i jedna mierzalna właściwość (REQ-07 mierzy kilka wskaźników jednej cechy) |
| Śledzalne | Łańcuch **RISK → REQ → TEST → RESULT** (sekcje 4, 5.12, 6) |

## Trade-offy

| Trade-off | Napięcie | Decyzja | Dlaczego? |
|---|---|---|---|
| **Recall vs FPR** (analogia FAR/FRR z przykładu FaceBank) | Fałszywa akceptacja (FN — sekret przechodzi) vs fałszywe odrzucenie (FP — czysty commit zablokowany). Niższy próg entropii = więcej wykrytych sekretów, ale i więcej alarmów | Reguły DOSTAWCA (wysoka precyzja) → BLOCK; reguły GENERYCZNE (niska precyzja) → domyślnie WARN, BLOCK dopiero z `--strict` | FN dla klucza dostawcy jest bardzo kosztowny; FP generycznych powoduje obchodzenie hooka — czyli też FN, tylko odroczony |
| Wykluczenie czystego hex | FN dla sekretów zapisanych w hex vs setki alarmów na git SHA / sha256 | Hex nie jest zgłaszany przez regułę entropii — **zaakceptowane ryzyko** | Hashe są w repozytoriach wszechobecne; bez wykluczenia FPR byłby nie do przyjęcia |
| **Fail-closed vs wygoda** | Błąd narzędzia blokuje pracę programisty | Każdy błąd → kod 2 → commit zablokowany, z czytelnym komunikatem. `--no-verify` istnieje — ryzyko zaakceptowane (R8) | Przepuszczony sekret kosztuje więcej (rotacja, incydent) niż chwila przestoju |
| Znacznik inline vs bezpieczeństwo | `commitseal:ignore` jest wygodny, ale łatwy do nadużycia | Znacznik działa tylko dla GENERYCZNYCH; dla DOSTAWCY wymagany baseline z uzasadnieniem | Wyjątek dla prawdziwego klucza musi być świadomą, udokumentowaną decyzją |
| Wydajność vs kompletność | Pliki > 1 MiB spowalniają skan | Pomijane **z ostrzeżeniem** (R9) | Duże pliki to zwykle dane/artefakty; ostrzeżenie zamiast cichego pominięcia |

## Kryteria akceptacji — pełna tabela z uzasadnieniem progów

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
| REQ-07 | Analiza statyczna; złożoność; mutation score; pokrycie | Reguły w 1 module; Ruff **0** błędów; C901 **≤ 10**; mutation score **≥ 80%**; pokrycie gałęzi ≥ 85% (**tylko wskazówka**) | `ruff`, `scripts/mutanty.py`, `pytest-cov` | `ruff.txt`, `mutanty_*.md`, `pokrycie.txt` | Coverage ≠ jakość (nie mierzy asercji) — dlatego główną miarą skuteczności testów jest mutation score |
| REQ-08 | Środowiska i kodowania | Python 3.11+; macOS i Linux (CI zielone); pliki CRLF / BOM / cp1250 obsłużone | macierz CI, testy EP plików | log CI, wynik pytest | Typowe środowisko zespołu; Windows świadomie poza zakresem |
