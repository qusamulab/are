import { registry } from "../core/registry.js";

import { androidFridaDetection } from "./android/frida-detection.js";
import { androidRootDetection } from "./android/root-detection.js";
import { androidDebuggerDetection } from "./android/debugger-detection.js";
import { androidDexObfuscationCheck } from "./android/dex-obfuscation-check.js";
import { androidRepackageDetection } from "./android/repackage-detection.js";
import { androidApkPacking } from "./android/apk-packing.js";
import { androidManifestExposure } from "./android/manifest-exposure.js";
import { androidSigningScheme } from "./android/signing-scheme.js";

import { iosJailbreakDetection } from "./ios/jailbreak-detection.js";
import { iosDebuggerDetection } from "./ios/debugger-detection.js";
import { iosClassDumpExposure } from "./ios/class-dump-exposure.js";

import { macosAntiDebug } from "./macos/anti-debug.js";
import { macosSymbolExposure } from "./macos/symbol-exposure.js";
import { macosCodesignCheck } from "./macos/codesign-check.js";

import { windowsAntiDebug } from "./windows/anti-debug.js";
import { windowsIntegrityCheck } from "./windows/integrity-check.js";
import { windowsDotnetObfuscationCheck } from "./windows/dotnet-obfuscation-check.js";

import { webSourcemapExposure } from "./web/sourcemap-exposure.js";
import { webJsObfuscationCheck } from "./web/js-obfuscation-check.js";
import { webDevtoolsDetection } from "./web/devtools-detection.js";

import { commonHookDetection } from "./common/hook-detection.js";
import { commonValueEncryption } from "./common/value-encryption.js";
import { kaguraObfuscation } from "./common/kagura-obfuscation.js";
import { commonBinaryHardening } from "./common/binary-hardening.js";
import { androidSslPinning } from "./android/ssl-pinning.js";
import { commonGoExposure } from "./common/go-exposure.js";
import { commonRustExposure } from "./common/rust-exposure.js";
import { commonSqliteExposure } from "./common/sqlite-exposure.js";
import { commonHybridExposure } from "./common/hybrid-exposure.js";
import { commonPythonExposure } from "./common/python-exposure.js";
import { commonElectronFuses } from "./common/electron-fuses.js";
import { commonGodotExposure } from "./common/godot-exposure.js";
import { androidPlayIntegrity } from "./android/play-integrity.js";
import { iosAppAttest } from "./ios/app-attest.js";
import { androidEmulatorDetection } from "./android/emulator-detection.js";
import { iosSslPinning } from "./ios/ssl-pinning.js";
import { iosKeychainExposure } from "./ios/keychain-exposure.js";
import { webWasmExposure } from "./web/wasm-exposure.js";
import { webCspCheck } from "./web/csp-check.js";
import { webAutomationDetection } from "./web/automation-detection.js";
import { commonSecretLeak } from "./common/secret-leak.js";
import { commonUnityExposure } from "./common/unity-exposure.js";
import { commonFlutterExposure } from "./common/flutter-exposure.js";
import { commonElectronExposure } from "./common/electron-exposure.js";

/**
 * Register all built-in defense modules. One module counters one class of RE
 * tooling/technique on one platform (plus `common` runtime defenses and
 * integrations with external hardening tools — see src/toolbelt/index.ts).
 */
export function registerBuiltins(): void {
  if (registry.all().length > 0) return; // idempotent: safe to call from tests and docs tooling
  // Android — countering jadx / apktool / adb / frida.
  registry.register(androidFridaDetection);
  registry.register(androidRootDetection);
  registry.register(androidDebuggerDetection);
  registry.register(androidDexObfuscationCheck);
  registry.register(androidRepackageDetection);
  registry.register(androidApkPacking);
  registry.register(androidManifestExposure);
  registry.register(androidSigningScheme);
  registry.register(androidSslPinning);
  registry.register(androidEmulatorDetection);
  registry.register(commonGoExposure);
  registry.register(commonRustExposure);
  registry.register(commonSqliteExposure);
  registry.register(commonHybridExposure);
  registry.register(commonPythonExposure);
  registry.register(commonElectronFuses);
  registry.register(commonGodotExposure);
  registry.register(androidPlayIntegrity);
  registry.register(iosAppAttest);

  // iOS — countering lldb / class-dump / jailbreak-based tooling.
  registry.register(iosJailbreakDetection);
  registry.register(iosDebuggerDetection);
  registry.register(iosClassDumpExposure);
  registry.register(iosSslPinning);
  registry.register(iosKeychainExposure);

  // macOS — countering lldb / Ghidra-IDA-Hopper / task-port reads.
  registry.register(macosAntiDebug);
  registry.register(macosSymbolExposure);
  registry.register(macosCodesignCheck);

  // Windows — countering x64dbg / IDA / dnSpy / binary patching.
  registry.register(windowsAntiDebug);
  registry.register(windowsIntegrityCheck);
  registry.register(windowsDotnetObfuscationCheck);

  // Web — countering DevTools / source-map recovery / bundle reading.
  registry.register(webSourcemapExposure);
  registry.register(webJsObfuscationCheck);
  registry.register(webDevtoolsDetection);
  registry.register(webWasmExposure);
  registry.register(webCspCheck);
  registry.register(webAutomationDetection);

  // Common — runtime defenses + native obfuscator integration.
  registry.register(commonHookDetection);
  registry.register(commonValueEncryption);
  registry.register(kaguraObfuscation);
  registry.register(commonBinaryHardening);
  registry.register(commonSecretLeak);
  registry.register(commonUnityExposure);
  registry.register(commonFlutterExposure);
  registry.register(commonElectronExposure);
}
