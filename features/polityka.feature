Feature: Polityka CommitSeal
  Werdykt zależy od typu reguły, wpisu w baseline, znacznika commitseal:ignore i opcji --strict.

  Scenario Outline: Werdykt dla wiersza <id> tablicy decyzyjnej
    Given plik z sekretem typu "<typ>"
    And znacznik commitseal:ignore w linii: "<znacznik>"
    And sekret zaakceptowany w baseline: "<baseline>"
    When uruchamiam skan CLI z opcją strict: "<strict>"
    Then werdykt to "<werdykt>"
    And kod wyjścia to <kod>

    Examples:
      | id  | typ        | baseline | znacznik | strict | werdykt | kod |
      | TD1 | DOSTAWCA   | nie      | nie      | tak    | BLOCK   | 1   |
      | TD2 | DOSTAWCA   | nie      | tak      | nie    | BLOCK   | 1   |
      | TD3 | DOSTAWCA   | tak      | tak      | tak    | IGNORE  | 0   |
      | TD4 | GENERYCZNE | nie      | nie      | nie    | WARN    | 0   |
      | TD5 | GENERYCZNE | nie      | nie      | tak    | BLOCK   | 1   |
      | TD6 | GENERYCZNE | nie      | tak      | tak    | IGNORE  | 0   |
      | TD7 | GENERYCZNE | tak      | nie      | tak    | IGNORE  | 0   |
