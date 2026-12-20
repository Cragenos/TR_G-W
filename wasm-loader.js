/**
 * Optional WASM core (spike).
 *
 * The artifact is embedded as base64 because Chrome blocks fetching .wasm
 * files from file:// pages. When no artifact is embedded the loader falls
 * back to plain text, so the app keeps working.
 *
 * Build (needs the Rust toolchain):
 *   cd wasm-core
 *   cargo build --release --target wasm32-unknown-unknown
 *   node ../tools/embed-wasm.js
 */
const WASM_BASE64 = '';

function decodeBase64(text) {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

const wasmApi = (() => {
  const api = { available: false, maskIpv4: (text) => String(text ?? '') };
  if (!WASM_BASE64) return api;
  try {
    const module = new WebAssembly.Module(decodeBase64(WASM_BASE64));
    const instance = new WebAssembly.Instance(module, {});
    const exports = instance.exports;
    const encoder = new TextEncoder();
    const decoder = new TextDecoder();
    api.maskIpv4 = (text) => {
      const input = encoder.encode(String(text ?? '')).slice(0, 60000);
      const inputPtr = exports.input_buffer();
      const memory = new Uint8Array(exports.memory.buffer);
      memory.set(input, inputPtr);
      const outPtr = exports.mask_ipv4(inputPtr, input.length);
      const length = new DataView(exports.memory.buffer).getUint32(outPtr, true);
      const out = new Uint8Array(exports.memory.buffer);
      return decoder.decode(out.subarray(outPtr + 4, outPtr + 4 + length));
    };
    api.available = true;
  } catch (e) {
    // A broken artifact must never break the app - keep the fallback.
  }
  return api;
})();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = { wasmApi, WASM_BASE64 };
}
