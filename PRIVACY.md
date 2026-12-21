# Prywatność i RODO

Dotyczy aplikacji **Translator logów Graylog / Wazuh** (wersja 1.x).

## Czym jest aplikacja

To lokalne narzędzie działające w przeglądarce (pliki otwierane z dysku,
`file://`). **Nie ma serwera, konta ani chmury** - całe przetwarzanie logów
odbywa się na komputerze użytkownika.

## Jakie dane przetwarza

Logi, które użytkownik wklei lub wczyta - mogą zawierać dane osobowe:
nazwy użytkowników, adresy IP, e-maile, hosty, numery PESEL/IBAN/kart,
hasła i tokeny.

## Dokąd trafiają dane

- **Domyślnie: nigdzie.** Aplikacja nie wysyła nic bez akcji użytkownika:
  brak telemetrii, analityki, ciasteczek i zdalnych zasobów (skrypty, fonty,
  obrazy są lokalne).
- **AI (opcjonalnie):** dopiero po kliknięciu i potwierdzeniu wybrane linie
  logów (lub skrót pogrupowanych zdarzeń) trafiają do endpointu wskazanego
  przez użytkownika - lokalnego modelu (np. Ollama) albo zdalnego dostawcy
  (np. Gemini). Przed wysłaniem działa maskowanie; przy wyłączonym maskowaniu
  lub zdalnym endpoincie aplikacja wymaga potwierdzenia, a w ustawieniach
  można całkowicie zablokować wysyłkę.
- **Import z API:** wyłącznie do serwera Graylog/Wazuh podanego przez
  użytkownika; `http://` do zdalnych hostów jest domyślnie blokowane.

## Co jest zapisywane w przeglądarce

Tylko trzy rzeczy (bez logów i bez klucza API):

| Klucz | Zawartość |
|---|---|
| `theme` | jasny/ciemny motyw |
| `customRules` | własne reguły wyjaśnień (mogą zawierać krótkie fragmenty logów wpisane przez użytkownika) |
| `maskingSettings` | ustawienia maskowania i własne wzorce |

Przycisk **„Wyczyść zapisane dane"** w stopce aplikacji usuwa je wszystkie.
Eksportowane raporty i pliki `.log` zapisuje użytkownik - ich retencja zależy od
niego.

## Role i obowiązki (RODO)

- Administrator danych to użytkownik (lub organizacja, która wdraża narzędzie) -
  aplikacja nie zbiera danych dla żadnego podmiotu trzeciego.
- Wysłanie logów do zdalnego dostawcy AI czyni go **podmiotem przetwarzającym** -
  potrzebna jest podstawa prawna i umowa powierzenia (DPA), a dla transferów
  poza EOG - właściwe zabezpieczenia.
- Zalecenia: minimalizuj (maskuj, włączaj wszystkie kategorie przed
  udostępnianiem), używaj lokalnych modeli gdy to możliwe, ustal
  retencję eksportów, nie wklejaj danych szczególnych kategorii bez podstawy.

## Zabezpieczenia

Treść logów jest renderowana wyłącznie jako tekst, CSP blokuje wstrzyknięty
kod, klucz API i logi żyją tylko w pamięci karty, dekompresja i regex są
limitowane, a repo ma strażników sekretów i manifest integralności.
Szczegóły ryzyk: [SECURITY.md](SECURITY.md).

## Ograniczenia

Maskowanie jest best-effort - przed udostępnieniem raportu sprawdź jego treść.
Filtry i sortowanie działają na oryginale, więc pełne logi pozostają w pamięci
karty do jej zamknięcia lub kliknięcia „Wyczyść".
