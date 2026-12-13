/**
 * A small, strict-enough JSON5 reader for project configs (HarmonyOS
 * `module.json5` / `app.json5` / `build-profile.json5`): comments, unquoted
 * keys, single-quoted strings, trailing commas, hex and signed numbers.
 * Returns undefined on malformed input instead of throwing.
 */

class Json5Error extends Error {}

export function parseJson5(text: string): unknown {
  try {
    const p = new Parser(text);
    const v = p.value();
    p.ws();
    if (!p.done()) throw new Json5Error("trailing content");
    return v;
  } catch {
    return undefined;
  }
}

const MAX_DEPTH = 200;

class Parser {
  private i = 0;
  private depth = 0;
  constructor(private readonly s: string) {
    if (s.charCodeAt(0) === 0xfeff) this.i = 1;
  }

  done(): boolean {
    return this.i >= this.s.length;
  }

  ws(): void {
    const s = this.s;
    while (this.i < s.length) {
      const c = s[this.i];
      if (c === " " || c === "\t" || c === "\n" || c === "\r" || c === " " || c === "﻿") this.i++;
      else if (c === "/" && s[this.i + 1] === "/") {
        const nl = s.indexOf("\n", this.i);
        this.i = nl === -1 ? s.length : nl + 1;
      } else if (c === "/" && s[this.i + 1] === "*") {
        const end = s.indexOf("*/", this.i + 2);
        if (end === -1) throw new Json5Error("unterminated comment");
        this.i = end + 2;
      } else break;
    }
  }

  value(): unknown {
    this.ws();
    const c = this.s[this.i];
    if (c === "{") return this.nested(() => this.object());
    if (c === "[") return this.nested(() => this.array());
    if (c === '"' || c === "'") return this.string();
    if (this.s.startsWith("true", this.i)) return (this.i += 4), true;
    if (this.s.startsWith("false", this.i)) return (this.i += 5), false;
    if (this.s.startsWith("null", this.i)) return (this.i += 4), null;
    return this.number();
  }

  private nested<T>(fn: () => T): T {
    if (++this.depth > MAX_DEPTH) throw new Json5Error("too deep");
    const v = fn();
    this.depth--;
    return v;
  }

  private object(): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    this.i++; // {
    for (;;) {
      this.ws();
      if (this.s[this.i] === "}") return this.i++, out;
      const key = this.s[this.i] === '"' || this.s[this.i] === "'" ? this.string() : this.ident();
      this.ws();
      if (this.s[this.i++] !== ":") throw new Json5Error("expected :");
      const v = this.value();
      if (key !== "__proto__") out[key] = v;
      this.ws();
      if (this.s[this.i] === ",") this.i++;
      else if (this.s[this.i] !== "}") throw new Json5Error("expected , or }");
    }
  }

  private array(): unknown[] {
    const out: unknown[] = [];
    this.i++; // [
    for (;;) {
      this.ws();
      if (this.s[this.i] === "]") return this.i++, out;
      out.push(this.value());
      this.ws();
      if (this.s[this.i] === ",") this.i++;
      else if (this.s[this.i] !== "]") throw new Json5Error("expected , or ]");
    }
  }

  private ident(): string {
    const m = /^[A-Za-z_$][\w$-]*/.exec(this.s.slice(this.i, this.i + 256));
    if (!m) throw new Json5Error("expected key");
    this.i += m[0].length;
    return m[0];
  }

  private string(): string {
    const q = this.s[this.i++];
    let out = "";
    while (this.i < this.s.length) {
      const c = this.s[this.i++];
      if (c === q) return out;
      if (c === "\\") {
        const e = this.s[this.i++];
        const simple: Record<string, string> = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f", v: "\v", "0": "\0" };
        if (e in simple) out += simple[e];
        else if (e === "u") {
          out += String.fromCharCode(parseInt(this.s.slice(this.i, this.i + 4), 16));
          this.i += 4;
        } else if (e === "x") {
          out += String.fromCharCode(parseInt(this.s.slice(this.i, this.i + 2), 16));
          this.i += 2;
        } else if (e === "\r" && this.s[this.i] === "\n") this.i++; // line continuation
        else if (e !== "\n") out += e;
      } else if (c === "\n") throw new Json5Error("newline in string");
      else out += c;
    }
    throw new Json5Error("unterminated string");
  }

  private number(): number {
    const m = /^[+-]?(0[xX][0-9a-fA-F]+|Infinity|NaN|(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?)/.exec(this.s.slice(this.i, this.i + 64));
    if (!m) throw new Json5Error("unexpected token");
    this.i += m[0].length;
    const body = m[0].replace(/^[+-]/, "");
    const sign = m[0].startsWith("-") ? -1 : 1;
    if (/^0[xX]/.test(body)) return sign * parseInt(body, 16);
    return sign * Number(body);
  }
}
