# OpenSSF Best Practices - przygotowane odpowiedzi (poziom „passing")

Jak złożyć wniosek:

Projekt jest już zarejestrowany w programie:

- ID projektu: **18640**
- Strona formularza: https://www.bestpractices.dev/en/projects/18640
- Stan na 2026-12-24: **in progress, 0%** (wszystkie kryteria `?`).
  Scorecard przyznaje za to 2/10 pkt; poziom **passing** daje 5/10 pkt.

Kroki (wymaga zalogowania jako właściciel projektu - GitHub OAuth):

1. Otwórz https://www.bestpractices.dev/en/projects/18640 i zaloguj się kontem
   z dostępem do projektu (konto przez GitHub).
2. Uzupełnij dane podstawowe: nazwa `TR_G-W` / `Translator logów`, opis,
   URL repozytorium `https://github.com/Cragenos/TR_G-W`, licencja `MIT`.
3. Wypełnij formularz odpowiedziami poniżej (formularz ma identyfikatory kryteriów;
   brzmienie pytań może się nieznacznie różnić - trzymaj się uzasadnień) i zapisz.
4. Po uzyskaniu poziomu „passing" badge w README zaktualizuje się sam
   (obecnie pokazuje „in progress").

## Basics

| Kryterium | Odpowiedź | Uzasadnienie |
|---|---|---|
| description_good | Yes | README (PL i EN) opisuje co robi aplikacja, dla kogo i czemu służy. |
| interaction | Yes | Interfejs webowy (`index.html`) - GUI w przeglądarce. |
| contribution | Yes | `CONTRIBUTING.md` opisuje zgłaszanie błędów i PR-y. |
| contribution_requirements | Yes | Tamże: test-first, pełny zestaw testów, wpis w CHANGELOG. |
| license_location | Yes | `LICENSE` (MIT) w katalogu głównym. |
| discussions | Yes | Publiczne issues na GitHubie. |

## Change Control

| Kryterium | Odpowiedź | Uzasadnienie |
|---|---|---|
| repo_public | Yes | Publiczne repozytorium GitHub. |
| repo_tracked | Yes | Git. |
| repo_distributed | Yes | Git jest rozproszony. |
| version_unique | Yes | Tagi `v1.0.0`, `v1.1.0`; wersja widoczna w UI. |
| version_semver | Yes | SemVer, opis w `CHANGELOG.md`. |
| release_notes | Yes | `CHANGELOG.md` (Keep a Changelog). |
| release_notes_vulns | N/A | Dotąd brak publicznie naprawianych podatności; gdy będą - wpis w CHANGELOG. |

## Reporting

| Kryterium | Odpowiedź | Uzasadnienie |
|---|---|---|
| bug_reporting | Yes | Issues na GitHubie. |
| vulnerability_reporting | Yes | `SECURITY.md` - prywatne zgłoszenie (GitHub Security Advisory / kontakt z opiekunem). |
| vulnerability_response | Yes | Proces: potwierdzenie i ocena zgłoszenia w ciągu 14 dni (opiekun projektu). |

## Quality

| Kryterium | Odpowiedź | Uzasadnienie |
|---|---|---|
| build | Yes | Aplikacja nie wymaga buildu - otwiera się `index.html`; opcjonalny rdzeń WASM ma `cargo build`. |
| build_common_tools | N/A | Brak buildu aplikacji (Node tylko do testów). |
| build_floss_tools | N/A | j.w. |
| test | Yes | 322 testy w Node bez zależności (`node tests/run.js`); dev-narzędzia opcjonalne. |
| test_invocation | Yes | Komenda opisana w README (sekcja „Testy"). |
| test_continuous_integration | Yes | GitHub Actions (`ci.yml`): testy, typecheck, integralność. |
| test_most | Yes | Testy jednostkowe i integracyjne wszystkich modułów + strażnicy formatów na 18 próbkach + fuzz + smoke w przeglądarce (Playwright: Firefox/WebKit). |
| test_policy | Yes | `CONTRIBUTING.md` wymaga testów dla zmian; pre-commit hook uruchamia zestaw. |
| tests_are_added | Yes | Każda zmiana w historii ma test (praktyka RED→GREEN). |
| warnings | Yes | tsc bez błędów; konsola przeglądarki bez błędów aplikacji. |
| warnings_strict | Yes | `tsc -p jsconfig.json` jako krok CI. |

## Security

| Kryterium | Odpowiedź | Uzasadnienie |
|---|---|---|
| know_secure_design | Yes | Treść logów zawsze jako tekst, CSP, brak `eval`, limity wejścia - opis w `SECURITY.md`. |
| know_common_errors | Yes | `SECURITY.md` dokumentuje przeglądane klasy błędów (XSS, injection, ReDoS, bomby dekompresji, sekrety) i odrzucone zgłoszenia skanerów. |
| crypto_published | Yes | Wyłącznie standardowe algorytmy (SHA-256, ed25519) przez `node:crypto`/WebCrypto. |
| crypto_call | Yes | Brak własnej kryptografii - używana biblioteka platformy. |
| crypto_keylength | N/A | Aplikacja nie zarządza kluczami szyfrowania; podpis manifestu to opcjonalne narzędzie deweloperskie. |
| crypto_working | N/A | j.w. |
| crypto_algorithm_agility | N/A | j.w. |
| delivered_secure | Yes | Brak zależności runtime; dev-zależności w `package.json`/`package-lock.json` (`npm ci`), akcje GitHub przypięte po SHA; `https://` dla zdalnych endpointów (http blokowane domyślnie). |
| input_validation | Yes | Kontrola granic parserów binarnych, sanityzacja JSON/localStorage, limity rozmiaru i długości regexów, fuzz-testy. |
| hardening | N/A | Brak kodu natywnego aplikacji (opcjonalny WASM budowany lokalnie). |
| no_leaked_credentials | Yes | Strażnicy w testach (wzorce sekretów, publiczne IP); klucz API nigdy nie zapisywany. |
| assurance_case | Yes | `SECURITY.md` (model zagrożeń, ocena CVSS, odrzucone zgłoszenia) + architektura w README. |

## Analysis

| Kryterium | Odpowiedź | Uzasadnienie |
|---|---|---|
| static_analysis | Yes | CodeQL na GitHubie, `tsc`, własny strażnik kodu (`tests/code-guard.test.js`). |
| static_analysis_fixed | Yes | Zgłoszenia skanerów naprawione lub odrzucone z uzasadnieniem w `SECURITY.md`. |
| dynamic_analysis | Yes | Fuzz-testy (własny generator + właściwości fast-check w CI), smoke w Chromium oraz Playwright (Firefox/WebKit). |
| dynamic_analysis_unsafe | N/A | Brak kodu natywnego. |
| dynamic_analysis_enable_assertions | Yes | Testy asertywne w Node; konsola przeglądarki sprawdzana w smoke. |
| dynamic_analysis_fixed | Yes | Błędy znalezione dynamicznie (np. przez smoke/fuzz) są naprawiane z testem regresji. |

## Po złożeniu

Badge w README (projekt 18640) jest już dodany i aktualizuje się automatycznie:

```md
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18640/badge)](https://www.bestpractices.dev/en/projects/18640)
```
