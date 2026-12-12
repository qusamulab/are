import type { DefenseModule, Platform, Target } from "./types.js";

/**
 * Central registry of defense modules. Modules self-register here so adding a
 * new RE-countermeasure is a one-line import (mirroring how a RE framework
 * registers analysis providers).
 */
export class ModuleRegistry {
  private modules = new Map<string, DefenseModule>();

  register(module: DefenseModule): void {
    if (this.modules.has(module.id)) {
      throw new Error(`Duplicate defense module id: ${module.id}`);
    }
    this.modules.set(module.id, module);
  }

  all(): DefenseModule[] {
    return [...this.modules.values()];
  }

  byPlatform(platform: Platform): DefenseModule[] {
    return this.all().filter(
      (m) => m.platform === platform || m.platform === "common",
    );
  }

  /** Modules that both match the target's platform and claim they can inspect it. */
  applicableTo(target: Target): DefenseModule[] {
    return this.byPlatform(target.platform).filter((m) => m.appliesTo(target));
  }

  get(id: string): DefenseModule | undefined {
    return this.modules.get(id);
  }
}

export const registry = new ModuleRegistry();
