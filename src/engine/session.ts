import { AsyncLocalStorage } from "node:async_hooks";
import path from "node:path";

/**
 * Scan sessions.
 *
 * A diagnosis runs ~50 modules against one target. Without sharing, each one
 * re-stats the path, re-walks the tree and re-inflates the same APK. A session
 * scopes two things to a single run:
 *
 *  - a **memo cache**, so the first module to need "the target's units" or
 *    "the target's members" pays for it and the rest reuse it;
 *  - the **excluded paths** (report/baseline files the run writes or reads),
 *    which used to be process-global state that leaked between runs.
 *
 * It is carried by AsyncLocalStorage so module code — including third-party
 * plugins written against the original `diagnose(target)` signature — needs no
 * extra parameter. Outside a session, nothing is cached and nothing extra is
 * excluded, which is exactly the old behaviour.
 */

export interface ScanSessionOptions {
  /** Files that must never be read as evidence (resolved to absolute). */
  exclude?: (string | undefined)[];
}

interface ScanSession {
  excluded: ReadonlySet<string>;
  cache: Map<string, Promise<unknown>>;
}

const storage = new AsyncLocalStorage<ScanSession>();

/** Run `fn` inside a fresh scan session. Nested calls start their own session. */
export function withScanSession<T>(opts: ScanSessionOptions, fn: () => Promise<T>): Promise<T> {
  const excluded = new Set(opts.exclude?.filter((f): f is string => !!f).map((f) => path.resolve(f)));
  return storage.run({ excluded, cache: new Map() }, fn);
}

/** True when `absPath` was excluded by the current session. */
export function isExcluded(absPath: string): boolean {
  return storage.getStore()?.excluded.has(absPath) ?? false;
}

/**
 * Memoise an async computation for the current session. Concurrent callers
 * share the same promise; a rejection is cached too (the input won't change
 * mid-run). Outside a session this simply calls `fn`.
 */
export function memo<T>(key: string, fn: () => Promise<T>): Promise<T> {
  const session = storage.getStore();
  if (!session) return fn();
  let hit = session.cache.get(key) as Promise<T> | undefined;
  if (!hit) {
    hit = fn();
    session.cache.set(key, hit);
  }
  return hit;
}
