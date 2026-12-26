# Platform guides

Every platform follows the same loop:
`are diagnose` → read findings → `are protect --from-diagnosis` → wire per `WIRING.md` → `are monitor` → gate in CI.

## Android
1. `are diagnose app-release.apk` or `app-release.aab` (manifest exposure, signing scheme, DEX obfuscation coverage, native hardening, pinning, secrets).
2. `are protect ./android-src --platform android` emits Frida/root/debugger/repackage/emulator checks, Play Integrity client + server verifier stub, R8/pinning guidance.
3. Verify the Play Integrity token **on your server** (nonce, package, signing cert digest, `MEETS_DEVICE_INTEGRITY`).
4. Gate releases in CI with `--fail-on high`.

An app bundle (`.aab`) is read directly, without `bundletool`: the protobuf manifest of every module, `base/dex`, `base/lib`, `base/res/xml` and assets. App-wide flags (debuggable, backup, cleartext) come from the `base` module, exported components from all of them. The signing scheme is the exception: Google Play signs the APKs it generates, so check that on a delivered APK.

## iOS
1. `are diagnose MyApp.ipa` (Info.plist, pinning, native hardening, secrets). Keychain accessibility and class-dump exposure are read from the source tree: `are diagnose ./ios-src -p ios`.
   - `ios.app-config` reads the Info.plist, XML or binary, of the app and each extension: App Transport Security turned off or relaxed (for everything, per domain, for web views or media), `UIFileSharingEnabled`, and custom URL schemes. It follows Apple's rule that `NSAllowsArbitraryLoads` is ignored when a narrower key is present, and leaves `localhost` exceptions alone.
2. `are protect ./ios-src --platform ios` emits jailbreak/debugger checks, ATS `NSPinnedDomains`, App Attest client + server stub.
3. The emitted App Attest verifier validates the x5c chain, nonce, key id, app id, counter and environment. **You supply Apple's App Attestation Root CA** (PEM, from apple.com/certificateauthority); ARE does not embed it. Persist `(keyId, publicKey, counter)` and require a strictly increasing counter on every assertion.

## HarmonyOS
1. `are diagnose entry-default-signed.hap` (auto-detected): `module.json` debug flag, exported abilities without a permission, cleartext in `network_config.json`, ArkGuard coverage measured from the `.abc` record paths, shipped `sourceMaps.map`, pinning, native hardening of `libs/*.so`.
2. On the DevEco project: `are diagnose . -p harmonyos` reads `app.json5` / `module.json5` (JSON5, test trees skipped) and each module's `build-profile.json5` + ArkGuard rule files.
3. `are protect . -p harmonyos` emits full-scope ArkGuard rules, a hardened `network_config.json` (no cleartext, `pin-set`) and a `certificatePinning` request helper.

HAP fixtures are synthetic today (built from the documented layout); a real DevEco-built HAP in the conformance suite is on the roadmap.

## Embedded / firmware
1. `are diagnose firmware.bin` (also `.hex` Intel HEX, `.srec`, `.uf2`, `.img`, `.trx`, uImage images, bare `.squashfs`/`.sqfs`/`.cramfs`/`.jffs2`/`.ubi`/`.ubifs`; ELF needs `-p embedded`).
   - **Rootfs carving.** Every SquashFS 4.0 (gzip, xz, lzma, lzo, lz4, zstd*), CramFS, JFFS2 (either endianness; zlib, lzo, rtime) and UBIFS (lzo, zlib, zstd*) in the image is extracted in-process, like `binwalk -e`. No external tools are needed. The decoded image and its carved files are shared by every module in the run, and other modules see the files as members/units named `squashfs@0x40000:/etc/shadow`.
   - **UBI.** Volumes are put back together from their erase blocks first, so a UBIFS or SquashFS inside one is read too; its files are named by volume, `ubi@0x40000/rootfs:/etc/shadow`.
   - `embedded.firmware-encryption`: per-4 KiB-block entropy (erased flash ignored) and a `binwalk`-style scan for SquashFS/CramFS/JFFS2/UBI/UBIFS/uImage/ELF; distinguishes *compressed* from *encrypted*, and reports how many files actually came out of each filesystem.
   - `embedded.rootfs-exposure`: private keys baked into every unit (SSH/dropbear host keys, TLS keys; certificates are ignored), debug/tracing tools (gdbserver, strace, tcpdump, frida-server, devmem…), unusual setuid/setgid binaries, world-writable paths.
   - `embedded.debug-surface`: empty or hashed account passwords (hashes are never echoed), telnetd/gdbserver/console shells, an interruptible U-Boot autoboot, unstripped ELF symbols, build-host paths (user names masked). Covers the image's strings *and* the rootfs text files (`/etc/shadow`, `inittab`, init scripts), with the file named in the evidence.
   - `common.secret-leak` runs on the image and every rootfs file; `common.binary-hardening` checks every ELF in the rootfs (PIE, NX, RELRO, canaries, stripped).

   \* zstd needs a Node with `zlib.zstdDecompressSync` (22.15+ / 23.8+). xz streams that use BCJ/delta filters and big-endian or pre-4.0 SquashFS are found and reported, but not extracted. JFFS2 files compressed with rubin or lzma, and fscrypt-encrypted UBIFS files, are listed without their content. UBIFS is read as of its last commit: for a dump of a running device, changes still in the journal are missing, and the report says so. Raw NAND dumps must have their OOB/ECC bytes removed first.
2. On the firmware project: `embedded.secure-boot` and `embedded.debug-port-lockdown` read Kconfig/`sdkconfig`/`prj.conf`/sources for MCUboot, ESP-IDF secure boot + flash encryption, signed FIT, STM32 RDP, nRF APPROTECT, ESP32 JTAG fuses, NXP CRP.
3. `are protect . -p embedded` emits per-vendor recipes for encryption, verified boot, lockdown and debug-surface removal.

## OWASP MASVS
On Android, iOS and HarmonyOS targets each finding names the [OWASP MASVS](https://mas.owasp.org/MASVS/) v2.1.0 controls it is about, assigned the way OWASP does for the matching MASTG tests and MASWE weaknesses. (OWASP's testing guide has no HarmonyOS tests; there the closest Android equivalent is used.) JSON, SARIF tags, HTML and Markdown reports carry the mapping, and all but SARIF add a status per control: *gap*, *accepted* (suppressed by your ignore rules), *no gap found* or *not assessed*. See [json.md](json.md).

ARE checks one side of some controls, so "no gap found" is not a pass. Cryptography, authentication, WebViews and privacy are not assessed at all.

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
