# Macierz śledzalności RISK → REQ → TEST → RESULT

> Powrót: [README.md](../README.md). Przypadki TC: [przypadki_testowe.md](przypadki_testowe.md);
> wyniki: [wyniki.md](wyniki.md). Stan: ETAP 8, 2026-12-11.

| RISK | REQ | TEST | RESULT |
|---|---|---|---|
| R1 — FN klucza dostawcy | REQ-01 | TC-01, TC-02, TC-06; korpus | **PASS** — recall DOSTAWCA 100% (200/200) |
| R2 — sekret w wyjściu/logach | REQ-03 | TC-07, TC-14, TC-19; `test_finding_repr_does_not_leak_secret` | **PASS** — 0 ujawnień (Hypothesis 1 200 przykładów) |
| R3 — fałszywe alarmy → obchodzenie | REQ-02, REQ-06 | TC-03, TC-04, TC-05, TC-11, TC-16; korpus | **PASS** — FPR 9,70% → 0,00% (D-02, D-03); ryzyko resztkowe: koszt filtra słów |
| R4 — working tree zamiast indeksu | REQ-01 | TC-17, TC-18; mutant M10 | **PASS** — skan czyta indeks; M10 zabity |
| R5 — ReDoS / długa linia | REQ-04 | TC-20; benchmark | **PASS** — maks. 0,13 s / linia; 1,25 s / 10 MB |
| R6 — fail-open | REQ-05 | TC-14, TC-15, TC-21; `test_hook_fails_closed_on_tool_error`; mutanty M4, M14 | **PASS** — każdy błąd → kod 2; mutanty zabite |
| R7 — sekret w historii | — | poza zakresem | **Ryzyko resztkowe** (Accept + Transfer) |
| R8 — `--no-verify` | — | krok dogfooding w `tests.yml` | **Częściowo** — skan w CI skonfigurowany (lokalnie kod 0), CI jeszcze nieuruchomione; ta sama logika = brak różnorodności |
| R9 — pliki > 1 MiB | — | TC-08, TC-09 | **PASS** — pominięcie z ostrzeżeniem `SKIPPED_TOO_LARGE` |
| R10 — sekret w baseline | REQ-03 | TC-12, TC-13; mutanty M11, M19 | **PASS** — plik zawiera tylko fingerprint |
| R11 — fałszywe klucze w repo | — | dogfooding na czystym klonie | **PASS** — BLOCK 0 (WARN 7: fałszywe alarmy na identyfikatorach testów w `wyniki_surowe/`) |
| R12 — kodowanie / CRLF / BOM | REQ-08 | TC-10 | **PASS** — poprawne linie i kolumny |
| R13 — zakres vs termin | — | plan etapów (historia commitów) | **PASS** — etapy 0–8 zrealizowane |
