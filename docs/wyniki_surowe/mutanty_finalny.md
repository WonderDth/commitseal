# Testowanie mutacyjne — 2026-12-11 18:34

Komenda dla każdego mutanta: `python -m pytest -x -q -m not perf -p no:cacheprovider -rf` (kopia projektu w tmp).

| ID | Plik | Kategoria | Co zmienia | Wynik | Pierwszy test, który zabił |
|---|---|---|---|---|---|
| M1 | `commitseal/entropy.py` | próg >= → > | entropia równa progowi przestaje być zgłaszana | zabity | `tests/unit/test_entropy.py::test_is_high_entropy_boundaries[H_na_granicy]` |
| M2 | `commitseal/config.py` | min. długość 20 → 21 | token 20-znakowy pomijany | zabity | `tests/unit/test_cli.py::test_env_entropy_threshold_changes_result` |
| M3 | `commitseal/config.py` | maska 4 → 6 znaków | maska ujawnia 6 znaków sekretu (REQ-03) | zabity | `tests/integration/test_e2e_hook.py::test_commit_blocked_by_hook` |
| M4 | `commitseal/cli.py` | kod błędu 2 → 0 | fail-open: błąd narzędzia przepuszcza commit (R6) | zabity | `tests/integration/test_e2e_hook.py::test_install_hook_refuses_to_overwrite_existing_hook` |
| M5 | `commitseal/policy.py` | wiersz TD2 → IGNORE | znacznik inline wycisza klucz dostawcy | zabity | `tests/bdd/test_polityka_bdd.py::test_werdykt_dla_wiersza_tablicy_decyzyjnej_id[TD2-DOSTAWCA-nie-tak-nie-BLOCK-1]` |
| M6 | `commitseal/config.py` | okno binarne 8192 → 8191 | NUL na indeksie 8191 nie oznacza binarnego | zabity | `tests/unit/test_scanner.py::test_binary_window_constant` |
| M7 | `commitseal/scanner.py` | limit rozmiaru > → >= | plik dokładnie 1 MiB pomijany (bajty z indeksu) | zabity | `tests/unit/test_scanner.py::test_size_limit_boundary[1048576-SCANNED]` |
| M8 | `commitseal/scanner.py` | limit rozmiaru > → >= | plik dokładnie 1 MiB pomijany (plik z dysku) | zabity | `tests/unit/test_scanner.py::test_size_limit_boundary[1048576-SCANNED]` |
| M9 | `commitseal/scanner.py` | usunięcie sprawdzania placeholderów | placeholdery zgłaszane jako hasła | zabity | `tests/unit/test_filters.py::test_generic_placeholders_not_reported[${DB_PASSWORD}]` |
| M10 | `commitseal/cli.py` | skan z dysku zamiast git show :path | working tree zamiast indeksu (R4) | zabity | `tests/integration/test_git_staged.py::test_index_vs_working_tree_clean_index_dirty_disk` |
| M11 | `commitseal/baseline.py` | fingerprint bez rule_id | ten sam sekret w dwóch regułach = jeden wpis | zabity | `tests/unit/test_baseline.py::test_fingerprint_is_first_16_hex_of_sha256` |
| M12 | `commitseal/config.py` | brak pomijania .git | skaner wchodzi do katalogu .git | zabity | `tests/unit/test_scanner.py::test_skipped_dirs_constant` |
| M13 | `commitseal/masking.py` | maska krótkich sekretów | krótki sekret (< 8) ujawnia 4 znaki | zabity | `tests/unit/test_masking.py::test_mask_boundaries[1-False]` |
| M14 | `commitseal/cli.py` | kod błędu 2 → 0 | nieobsłużony wyjątek kończy się kodem 0 (fail-open) | zabity | `tests/unit/test_cli.py::test_internal_error_exit_code_2` |
| M15 | `commitseal/policy.py` | tablica decyzyjna TD5 | --strict nie blokuje reguł generycznych | zabity | `tests/bdd/test_polityka_bdd.py::test_werdykt_dla_wiersza_tablicy_decyzyjnej_id[TD5-GENERYCZNE-nie-nie-tak-BLOCK-1]` |
| M16 | `commitseal/filters.py` | wykluczenie data URI | „metadata:” traktowane jak data URI (FN) | zabity | `tests/unit/test_filters.py::test_word_ending_with_data_is_not_a_data_uri` |
| M17 | `commitseal/scanner.py` | stan bloku PEM (D-01) | po stopce PEM skaner nadal pomija linie | zabity | `tests/unit/test_scanner.py::test_bare_token_right_after_pem_footer_is_reported` |
| M18 | `commitseal/config.py` | walidacja konfiguracji | próg entropii 0 akceptowany | zabity | `tests/unit/test_config.py::test_invalid_entropy_threshold[0]` |
| M19 | `commitseal/baseline.py` | walidacja baseline | wpis baseline bez uzasadnienia akceptowany | zabity | `tests/unit/test_baseline.py::test_load_invalid_baseline_is_an_error[puste_uzasadnienie]` |
| M20 | `commitseal/filters.py` | próg filtra słów >= → > (D-03) | token na granicy 4,5 nie jest „słowem” | zabity | `tests/unit/test_filters.py::test_looks_like_words_boundary[abcdEfghi-True]` |
| M21 | `commitseal/gitio.py` | filtr plików staged | usunięte pliki trafiają do skanu indeksu | zabity | `tests/integration/test_git_staged.py::test_deleted_file_in_index_is_ignored` |
| M22 | `commitseal/gitio.py` | install-hook bez --force | nadpisanie cudzego hooka bez pytania | zabity | `tests/integration/test_e2e_hook.py::test_install_hook_refuses_to_overwrite_existing_hook` |

**Mutation score: 22/22 = 100.0%** (kryterium REQ-07: ≥ 80% → PASS). Czas: 91 s.
