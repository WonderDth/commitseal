# CommitSeal — zarządzanie jakością narzędzia blokującego wycieki sekretów

> Projekt zaliczeniowy — **Zarządzanie jakością**, Uniwersytet Łódzki, WFiIS, semestr zimowy 2026/2027.
> Status: **szkic (ETAP 0 — szkielet repozytorium)**. Sekcje są uzupełniane w kolejnych etapach.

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

_Do uzupełnienia w ETAPIE 1: cel systemu, główni użytkownicy, podstawowy sposób działania, diagram przepływu hooka._

## 2. Wymagania jakościowe

_Do uzupełnienia w ETAPIE 1: wybrane cechy ISO/IEC 25010:2023 z uzasadnieniem i trade-offami._

## 3. Kryteria akceptacji

_Do uzupełnienia w ETAPIE 1: mierzalne kryteria dla REQ-01..REQ-08._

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
