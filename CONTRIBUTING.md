# Współtworzenie

Dzięki za zainteresowanie! Projekt to lokalny translator logów w czystym JS.

## Zgłaszanie błędów i pomysłów

- Otwórz issue na GitHubie: https://github.com/Cragenos/TR_G-W/issues
- Podatności bezpieczeństwa zgłaszaj prywatnie (patrz [SECURITY.md](SECURITY.md)),
  nie publicznym issue.

## Zmiany w kodzie

1. Zrób fork i gałąź: `git switch -c fix/krotki-opis`.
2. Zmiany rób test-first: najpierw test, który nie przechodzi, potem kod.
3. Uruchom cały zestaw przed PR-em:

   ```
   npm ci
   node tests/run.js
   npm run typecheck
   node tools/verify-integrity.js --write   # jeśli zmieniałeś pliki runtime
   ```

   (`node tests/run.js` działa też bez `npm ci` - testy fast-check są wtedy
   pomijane. `npm ci` instaluje dev-zależności z `package-lock.json`: fast-check
   i TypeScript.)

   (te same kroki sprawdza CI i hook `.githooks/pre-commit`,
   aktywowany przez `git config core.hooksPath .githooks`)
4. Dopisz wpis w [CHANGELOG.md](CHANGELOG.md) (sekcja Unreleased / nowa wersja).
5. Otwórz Pull Request z opisem: co, dlaczego i jak sprawdzone.

## Zasady kodu

- Bez zależności runtime i bez buildu - aplikacja ma działać z `file://`.
  Dev-zależności (fast-check, TypeScript) są tylko w `package.json` /
  `package-lock.json`; nie dodawaj zależności runtime ani niepinowanych akcji.
- Treść logów zawsze jako tekst (`textContent`), nigdy przez `innerHTML`
  (pilnuje tego `tests/code-guard.test.js`).
- Brak telemetrii - nie dodawaj analityki, beaconów ani zdalnych zasobów.
- Nowe formaty logów: parser + test + próbka w `samples/` + wpis w README.

## Licencja

Wkładając kod, zgadzasz się na licencję [MIT](LICENSE) projektu.
