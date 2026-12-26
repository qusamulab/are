/**
 * Scanning + module-building helpers — the public surface plugins import
 * (`dist/engine/scan.js`). The implementation is split by concern:
 *
 *   walk.ts      directory walking, skip-lists, source extensions
 *   units.ts     loading a target's text and matching indicators
 *   target.ts    "what is this path?" (memoised stat + kind detection)
 *   session.ts   per-run cache and exclusions
 *   emit.ts      writing protect output
 *   presence.ts  the `presenceModule` factory and `requireSourceDir`
 *   firmware.ts  a firmware image opened once: decoded bytes + carved rootfs
 */

export { SOURCE_EXTENSIONS, walkSource, type WalkOptions } from "./walk.js";
export {
  loadTargetUnits,
  matchUnits,
  scanSource,
  scanTarget,
  scannedLabel,
  type LoadedUnits,
  type ScanResult,
  type TargetScan,
} from "./units.js";
export { inspectTarget, type TargetInfo } from "./target.js";
export { withScanSession, memo, type ScanSessionOptions } from "./session.js";
export { emitFiles, emitProtect, type EmitSpec } from "./emit.js";
export { guardTarget, presenceModule, requireSourceDir, type PresenceModuleConfig } from "./presence.js";
export { loadFirmware, rootfsFiles, rootfsLabel, rootfsSummary, type FirmwareView, type RootfsFile } from "./firmware.js";
export { findingKit, protectHint, type FindingKit, type FindingSpec } from "../core/finding.js";
