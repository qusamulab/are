# Platform guides

Every platform follows the same loop:
`are diagnose` → read findings → `are protect --from-diagnosis` → wire per `WIRING.md` → `are monitor` → gate in CI.

## Android
1. `are diagnose app-release.apk` (manifest exposure, signing scheme, DEX obfuscation coverage, native hardening, pinning, secrets).
2. `are protect ./android-src --platform android` emits Frida/root/debugger/repackage/emulator checks, Play Integrity client + server verifier stub, R8/pinning guidance.
3. Verify the Play Integrity token **on your server** (nonce, package, signing cert digest, `MEETS_DEVICE_INTEGRITY`).
4. Gate releases in CI with `--fail-on high`.

## iOS
1. `are diagnose MyApp.ipa` (ATS, keychain accessibility, class-dump exposure, pinning, hardening).
2. `are protect ./ios-src --platform ios` emits jailbreak/debugger checks, ATS `NSPinnedDomains`, App Attest client + server stub.
3. The emitted App Attest verifier validates the x5c chain, nonce, key id, app id, counter and environment. **You supply Apple's App Attestation Root CA** (PEM, from apple.com/certificateauthority); ARE does not embed it. Persist `(keyId, publicKey, counter)` and require a strictly increasing counter on every assertion.

## Windows
`are diagnose game.exe`: PE hardening (ASLR/DEP/CFG), .NET protector markers, anti-debug, integrity. Unity Mono (`Assembly-CSharp.dll`) is flagged; prefer IL2CPP + a native protector (`are tools -p windows`).

## macOS
`are diagnose MyApp` (Mach-O, fat supported): PIE, stripped symbols, hardened runtime/entitlements, code signature.

## Web
Point at the **build output** (`dist/`): source maps, JS obfuscation, Wasm name/DWARF sections, CSP, secrets in bundles, automation/devtools detection. Remember: anything shipped to a browser is readable; keep secrets server-side.

## Runtimes
Electron (asar: source maps, unpacked app, `.jsc` bytecode), Flutter (debug kernel blob, `--obfuscate`), Unity (Mono vs IL2CPP metadata) are covered by `common.*` modules and apply across platforms.

## More runtimes
Go (`common.go-exposure`), Rust (`common.rust-exposure`), SQLite (`common.sqlite-exposure`), React Native/Cordova/Capacitor (`common.hybrid-exposure`), packaged Python (`common.python-exposure`) Electron Fuses (`common.electron-fuses`) and Godot (`common.godot-exposure`) follow the same diagnose → protect → verify loop; `are protect` emits a hardening guide for each.
