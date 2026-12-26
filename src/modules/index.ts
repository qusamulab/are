import { registry } from "../core/registry.js";
import type { DefenseModule } from "../core/types.js";

import { androidApkPacking } from "./android/apk-packing.js";
import { androidDebuggerDetection } from "./android/debugger-detection.js";
import { androidDexObfuscationCheck } from "./android/dex-obfuscation-check.js";
import { androidEmulatorDetection } from "./android/emulator-detection.js";
import { androidFridaDetection } from "./android/frida-detection.js";
import { androidManifestExposure } from "./android/manifest-exposure.js";
import { androidPlayIntegrity } from "./android/play-integrity.js";
import { androidRepackageDetection } from "./android/repackage-detection.js";
import { androidRootDetection } from "./android/root-detection.js";
import { androidSigningScheme } from "./android/signing-scheme.js";
import { androidSslPinning } from "./android/ssl-pinning.js";
import { commonBinaryHardening } from "./common/binary-hardening.js";
import { commonElectronExposure } from "./common/electron-exposure.js";
import { commonElectronFuses } from "./common/electron-fuses.js";
import { commonFlutterExposure } from "./common/flutter-exposure.js";
import { commonGoExposure } from "./common/go-exposure.js";
import { commonGodotExposure } from "./common/godot-exposure.js";
import { commonHookDetection } from "./common/hook-detection.js";
import { commonHybridExposure } from "./common/hybrid-exposure.js";
import { kaguraObfuscation } from "./common/kagura-obfuscation.js";
import { commonPythonExposure } from "./common/python-exposure.js";
import { commonRustExposure } from "./common/rust-exposure.js";
import { commonSecretLeak } from "./common/secret-leak.js";
import { commonSqliteExposure } from "./common/sqlite-exposure.js";
import { commonUnityExposure } from "./common/unity-exposure.js";
import { commonValueEncryption } from "./common/value-encryption.js";
import { embeddedDebugPortLockdown } from "./embedded/debug-port-lockdown.js";
import { embeddedDebugSurface } from "./embedded/debug-surface.js";
import { embeddedFirmwareEncryption } from "./embedded/firmware-encryption.js";
import { embeddedRootfsExposure } from "./embedded/rootfs-exposure.js";
import { embeddedSecureBoot } from "./embedded/secure-boot.js";
import { harmonyosAppConfig } from "./harmonyos/app-config.js";
import { harmonyosArkguardObfuscation } from "./harmonyos/arkguard-obfuscation.js";
import { harmonyosSslPinning } from "./harmonyos/ssl-pinning.js";
import { iosAppAttest } from "./ios/app-attest.js";
import { iosAppConfig } from "./ios/app-config.js";
import { iosClassDumpExposure } from "./ios/class-dump-exposure.js";
import { iosDebuggerDetection } from "./ios/debugger-detection.js";
import { iosJailbreakDetection } from "./ios/jailbreak-detection.js";
import { iosKeychainExposure } from "./ios/keychain-exposure.js";
import { iosSslPinning } from "./ios/ssl-pinning.js";
import { macosAntiDebug } from "./macos/anti-debug.js";
import { macosCodesignCheck } from "./macos/codesign-check.js";
import { macosSymbolExposure } from "./macos/symbol-exposure.js";
import { webAutomationDetection } from "./web/automation-detection.js";
import { webCspCheck } from "./web/csp-check.js";
import { webDevtoolsDetection } from "./web/devtools-detection.js";
import { webJsObfuscationCheck } from "./web/js-obfuscation-check.js";
import { webSourcemapExposure } from "./web/sourcemap-exposure.js";
import { webWasmExposure } from "./web/wasm-exposure.js";
import { windowsAntiDebug } from "./windows/anti-debug.js";
import { windowsDotnetObfuscationCheck } from "./windows/dotnet-obfuscation-check.js";
import { windowsIntegrityCheck } from "./windows/integrity-check.js";

/**
 * Every built-in defense module, grouped by platform. One module counters one
 * class of RE tooling/technique on one platform (plus `common` runtime/packaging
 * modules and integrations with external hardening tools — see
 * src/toolbelt/index.ts). Order here is the order modules run in.
 */
export const BUILTIN_MODULES: readonly DefenseModule[] = [
  // Android — countering jadx / apktool / adb / frida.
  androidFridaDetection,
  androidRootDetection,
  androidDebuggerDetection,
  androidDexObfuscationCheck,
  androidRepackageDetection,
  androidApkPacking,
  androidManifestExposure,
  androidSigningScheme,
  androidSslPinning,
  androidEmulatorDetection,
  androidPlayIntegrity,

  // iOS — countering lldb / class-dump / jailbreak-based tooling.
  iosJailbreakDetection,
  iosDebuggerDetection,
  iosClassDumpExposure,
  iosSslPinning,
  iosKeychainExposure,
  iosAppConfig,
  iosAppAttest,

  // HarmonyOS — countering hdc / abc decompilers / MITM.
  harmonyosAppConfig,
  harmonyosArkguardObfuscation,
  harmonyosSslPinning,

  // macOS — countering lldb / Ghidra-IDA-Hopper / task-port reads.
  macosAntiDebug,
  macosSymbolExposure,
  macosCodesignCheck,

  // Windows — countering x64dbg / IDA / dnSpy / binary patching.
  windowsAntiDebug,
  windowsIntegrityCheck,
  windowsDotnetObfuscationCheck,

  // Web — countering DevTools / source-map recovery / bundle reading.
  webSourcemapExposure,
  webJsObfuscationCheck,
  webDevtoolsDetection,
  webWasmExposure,
  webCspCheck,
  webAutomationDetection,

  // Embedded — countering binwalk / flash dumps / debug probes.
  embeddedFirmwareEncryption,
  embeddedDebugSurface,
  embeddedRootfsExposure,
  embeddedSecureBoot,
  embeddedDebugPortLockdown,

  // Common — runtime defenses, native obfuscator integration, runtimes & packaging.
  commonHookDetection,
  commonValueEncryption,
  kaguraObfuscation,
  commonBinaryHardening,
  commonSecretLeak,
  commonUnityExposure,
  commonFlutterExposure,
  commonElectronExposure,
  commonElectronFuses,
  commonGoExposure,
  commonRustExposure,
  commonSqliteExposure,
  commonHybridExposure,
  commonPythonExposure,
  commonGodotExposure,
];

/** Register all built-in defense modules (idempotent: safe from tests and docs tooling). */
export function registerBuiltins(): void {
  if (registry.all().length > 0) return;
  for (const m of BUILTIN_MODULES) registry.register(m);
}
