# Rejestr ryzyk (pełny)

> Część raportu CommitSeal przeniesiona z `README.md` w ETAPIE 8 (README ma być krótki). Dokumentacja planistyczna — powstała **przed implementacją** (commit `776f372`).
> Powrót: [README.md](../README.md).

Skala: prawdopodobieństwo **P** i skutek **I** w skali 1–5; **Score = P × I**.
Progi: **1–5 niskie**, **6–12 średnie**, **15–25 wysokie**. Reakcje: **Avoid / Mitigate / Transfer / Accept**.
Źródła ryzyk wg Sommerville’a: technologia, ludzie, organizacja, narzędzia, wymagania, estymacja.

## 4.1 Rejestr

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

## 4.2 Macierz 5×5 (P × I)

| P \ I | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| **5** | 5 | 10 | 15 | 20 | 25 |
| **4** | 4 | 8: **R11** | 12 | 16: **R3** | 20 |
| **3** | 3 | 6: **R12** | 9: **R13** | 12: **R4, R8** | 15: **R2, R7** |
| **2** | 2 | 4 | 6: **R9** | 8: **R5** | 10: **R1, R6, R10** |
| **1** | 1 | 2 | 3 | 4 | 5 |

Wartość w komórce = score. Strefa wysoka (≥ 15): R3, R2, R7.

## 4.3 Priorytetyzacja i wpływ na plan testów

| Priorytet | Ryzyka (score) | Konsekwencja dla jakości |
|---|---|---|
| 1 — wysokie | R3 (16), R2 (15), R7 (15) | R3: korpus negatywny ≥ 800 przykładów i KA FPR; R2: testy własności maskowania i pełnego wyjścia; R7: świadomie poza zakresem — opisane jako ryzyko resztkowe |
| 2 — średnie, I ≥ 4 | R4, R8 (12), R1, R6, R10 (10), R5 (8) | Testy integracyjne z prawdziwym gitem (R4), dogfooding w CI (R8), korpus pozytywny (R1), mutant fail-open (R6), test zawartości baseline (R10), testy perf (R5) |
| 3 — średnie, I ≤ 3 | R13 (9), R11 (8), R9, R12 (6) | Plan etapów (R13), generator fałszywych kluczy (R11), BVA rozmiaru (R9), EP kodowań (R12) |

**Uwaga (R8, Ariane 5):** skan w CI uruchamia **tę samą logikę** co hook. To redundancja bez różnorodności —
chroni przed `--no-verify`, ale **nie** przed błędem w regułach (wspólny błąd przechodzi przez obie warstwy).
Prawdziwą różnorodność dałoby drugie, niezależne narzędzie w CI — opisane jako usprawnienie w sekcji 7.
