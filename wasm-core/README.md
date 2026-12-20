# wasm-core (spike)

Minimalny, bezpieczny rdzeń w Rust kompilowany do WASM - eksperyment, czy ryzykowną część (parsowanie tekstu, później regex) można przenieść poza JS.

## Co jest

- `src/lib.rs` - `mask_ipv4_text` (numerowane placeholdery `[IP-N]` dla IPv4) oraz dopasowania regex przez crate `regex` o **czasie liniowym** (brak ryzyka ReDoS):
  - `regex_test(pattern_len, text_len)` - 1/0/-1 (brak wsparcia),
  - `regex_spans(pattern_len, text_len)` - liczba trafień + offsety w buforze wyjściowym,
  - wzorce spoza składni crate'a (lookaround, backreference) zwracają -1 i JS używa własnego silnika.
- ABI: `input_buffer()`, `output_buffer()`, `mask_ipv4(ptr, len)`.
- `../wasm-loader.js` - ładuje artefakt z base64 (Chrome blokuje `fetch` plików `.wasm` z `file://`), a bez artefaktu zwraca bezpieczny fallback (zwykły tekst).
- `../tests/wasm.test.js` - testy; test maskowania pomija się, dopóki artefakt nie jest zbudowany.
- `../tools/embed-wasm.js` - osadza zbudowany artefakt w loaderze.

## Jak zbudować

Toolchain Rust jest zainstalowany w tym środowisku (`rustup`, target
`wasm32-unknown-unknown`), a zbudowany artefakt jest już osadzony
w `../wasm-loader.js` - test `wasm: masks IPv4 when the artifact is built`
przechodzi. Po zmianie w `src/lib.rs` powtórz:

```
cd wasm-core
cargo build --release --target wasm32-unknown-unknown
cd ..
node tools/embed-wasm.js   # wpisze base64 do wasm-loader.js
node tests/run.js          # test wasm maskowania
```

Testy jednostkowe Rust wymagają natywnego linkera (MSVC Build Tools na
Windows); bez niego zachowanie rdzenia weryfikuje test Node na artefakcie
WASM.

`cargo` wymaga też `.cargo/config.toml` z `[target.wasm32-unknown-unknown] rustflags` tylko jeśli chcesz niestandardowe flagi - nie jest to potrzebne.

## Po co

- Rust daje brak błędów pamięci w parserach binarnych.
- Gdyby rdzeń używał crate `regex`, ReDoS byłby niemożliwy (silnik o czasie liniowym) - to zamyka jedyne Medium z oceny CVSS (SECURITY.md).

Koszt: toolchain do buildu (artefakt można commitować), ograniczenie do `file://`
wymusza osadzanie base64 (przy `regex` artefakt ma ok. 1 MB, base64 ok. 1.4 MB).
Przeglądarka musi pozwolić na kompilację WASM: CSP aplikacji zawiera
`'wasm-unsafe-eval'` (bez `unsafe-eval`).
