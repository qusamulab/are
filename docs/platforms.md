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

## HarmonyOS
1. `are diagnose entry-default-signed.hap` (auto-detected): `module.json` debug flag, exported abilities without a permission, cleartext in `network_config.json`, ArkGuard coverage measured from the `.abc` record paths, shipped `sourceMaps.map`, pinning, native hardening of `libs/*.so`.
2. On the DevEco project: `are diagnose . -p harmonyos` reads `app.json5` / `module.json5` (JSON5, test trees skipped) and each module's `build-profile.json5` + ArkGuard rule files.
3. `are protect . -p harmonyos` emits full-scope ArkGuard rules, a hardened `network_config.json` (no cleartext, `pin-set`) and a `certificatePinning` request helper.

HAP fixtures are synthetic today (built from the documented layout); a real DevEco-built HAP in the conformance suite is on the roadmap.

## Embedded / firmware
1. `are diagnose firmware.bin` (also `.hex` Intel HEX, `.srec`, `.uf2`, `.img`, uImage/SquashFS images; ELF needs `-p embedded`).
   - `embedded.firmware-encryption`: per-4 KiB-block entropy (erased flash ignored) and a `binwalk`-style scan for SquashFS/CramFS/JFFS2/UBI/uImage/ELF; distinguishes *compressed* from *encrypted*.
   - `embedded.debug-surface`: empty or hashed account passwords (hashes are never echoed), telnetd/gdbserver/console shells, an interruptible U-Boot autoboot, unstripped ELF symbols, build-host paths (user names masked).
   - `common.secret-leak` also runs on the decoded image (private keys, API keys).
2. On the firmware project: `embedded.secure-boot` and `embedded.debug-port-lockdown` read Kconfig/`sdkconfig`/`prj.conf`/sources for MCUboot, ESP-IDF secure boot + flash encryption, signed FIT, STM32 RDP, nRF APPROTECT, ESP32 JTAG fuses, NXP CRP.
3. `are protect . -p embedded` emits per-vendor recipes for encryption, verified boot, lockdown and debug-surface removal.

## Proving pinning with a capture
Static checks only see that pinning *code* exists. To see whether it *holds*:
1. Route the device through an intercepting proxy (mitmproxy, Burp, Charles) whose CA the device trusts.
2. Record the **device side** of the session as pcap/pcapng (e.g. `tcpdump -i any -w mitm.pcap` on an emulator/rooted test device, or on the host interface the device connects through) while exercising the app.
3. `are pinning mitm.pcap` — per host: **bypassed** (handshake with the proxy completed and application data flowed), **enforced** (certificate alert, encrypted alert instead of Finished, or a close right after the handshake as OkHttp does), or **inconclusive**. TLS 1.2 also shows the presented certificate's issuer (e.g. `mitmproxy`).
4. `are diagnose app.apk --capture mitm.pcap` files the verdicts under `<platform>.ssl-pinning.capture-*`, so `--fail-on`, baselines and `protect --from-diagnosis` treat a bypass like any other gap.

Nothing is decrypted: only plaintext TLS framing (ClientHello, ServerHello, TLS ≤ 1.2 certificates, alerts, record counts) is read.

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
