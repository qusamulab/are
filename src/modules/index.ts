import { registry } from "../core/registry.js";
import { androidFridaDetection } from "./android/frida-detection.js";

/**
 * Register all built-in defense modules. Add new RE-countermeasures here.
 * Roadmap (one module per RE tool/technique, per platform):
 *   android: root-detection, debugger-detection, dex-obfuscation-check, repackage-detection
 *   ios:     jailbreak-detection, debugger-detection, class-dump-exposure
 *   windows: anti-debug, dotnet-obfuscation-check, integrity-check
 *   macos:   anti-debug (ptrace/sysctl), symbol-exposure, codesign-check
 *   common:  value-encryption, hook-detection
 */
export function registerBuiltins(): void {
  registry.register(androidFridaDetection);
}
