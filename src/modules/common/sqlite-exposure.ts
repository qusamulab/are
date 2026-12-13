import { runtimeModule, type FindingInput } from "../kit.js";
import { findMembers, readText } from "../../engine/members.js";

/**
 * Common — shipped SQLite databases.
 *
 * A `.db` bundled in an APK/IPA/app directory is opened with `sqlite3`. If it
 * is plaintext and its schema looks like users/tokens/credentials, the data
 * (or at minimum the data model and any seeded rows) is handed over. SQLCipher
 * databases have no "SQLite format 3" header — random bytes from byte 0.
 */

const ID = "common.sqlite-exposure";
const HEADER = Buffer.from("SQLite format 3\0", "latin1");
const DB_NAME = /\.(db|sqlite3?|sqlitedb|db3)$/i;
const SENSITIVE = /\b(password|passwd|secret|token|api_?key|credential|session|auth|credit_?card|card_?number|ssn|private_?key|refresh_?token)\b/i;
const SQLCIPHER = ["net.zetetic", "SQLCipher", "sqlcipher", "PRAGMA key", "GRDB.swift/SQLCipher", "sqlcipher_export", "SQLiteCipher"];

const GUIDE = `# SQLite hardening (emitted by ARE)

- **Don't ship pre-populated databases with secrets or user data.** Seed
  non-sensitive reference data only; fetch the rest after authentication.
- **Encrypt at rest with SQLCipher** (Android: net.zetetic:sqlcipher-android;
  iOS/macOS: SQLCipher or GRDB+SQLCipher). Derive the key from a per-install
  secret held in the Android Keystore / iOS Keychain — never a literal in code
  (see \`are diagnose\`'s secret-leak findings).
- Mark the file excluded from backups when it holds user data
  (\`android:allowBackup=false\`, \`isExcludedFromBackup\` on iOS).
- A key that ships with the app only raises the bar: anyone with the binary can
  recover it. Treat SQLCipher as protection for a lost device, not for a
  determined analyst of your own build.
`;

export const commonSqliteExposure = runtimeModule({
  id: ID,
  name: "SQLite database exposure",
  description: "Finds plaintext SQLite databases bundled in the artifact and flags sensitive-looking schemas; recognises SQLCipher.",
  threats: ["sqlite3", "DB Browser for SQLite", "static analysis", "backup extraction"],
  platforms: ["android", "ios", "harmonyos", "macos", "windows", "common"],
  guide: { dir: ["common", "sqlite"], file: "SQLITE_HARDENING.md", text: GUIDE, summary: "Emitted a SQLite/SQLCipher hardening guide." },
  async detect(listing) {
    const out: FindingInput[] = [];
    const dbs = findMembers(listing, DB_NAME).slice(0, 50);
    const plain: string[] = [];
    const sensitive: string[] = [];
    for (const m of dbs) {
      const buf = await m.read();
      if (!buf || buf.length < 100) continue;
      if (!buf.subarray(0, 16).equals(HEADER)) continue;
      plain.push(m.name);
      // CREATE TABLE statements are stored verbatim in sqlite_master.
      const schema = (buf.toString("latin1").match(/CREATE TABLE[^;]{0,400}/gi) ?? []).join("\n");
      if (SENSITIVE.test(schema)) sensitive.push(m.name);
    }
    if (sensitive.length) {
      out.push({ suffix: "sensitive-schema", title: `Plaintext database with sensitive-looking schema: ${sensitive.length}`, severity: "high", description: "A bundled SQLite file is unencrypted and its tables/columns mention passwords, tokens, sessions or similar.", evidence: sensitive, remediation: "Do not ship it; create it at runtime, and encrypt with SQLCipher keyed from the Keystore/Keychain." });
    }
    const rest = plain.filter((p) => !sensitive.includes(p));
    if (rest.length) {
      out.push({ suffix: "plaintext-db", title: `${rest.length} plaintext SQLite database(s) bundled`, severity: "low", description: "Anyone can open these with sqlite3 and read the schema and seeded rows.", evidence: rest, remediation: "Confirm they hold nothing sensitive, or encrypt with SQLCipher." });
    }
    if (listing.kind === "source-dir") {
      const src = findMembers(listing, /\.(kt|java|swift|m|cs|js|ts|gradle|kts|podspec|plist)$|Podfile$|build\.gradle$/i).slice(0, 2000);
      let cipher = false;
      for (const m of src) {
        const t = await readText(m);
        if (SQLCIPHER.some((k) => t.includes(k))) { cipher = true; break; }
      }
      if (cipher) out.push({ suffix: "sqlcipher-present", title: "SQLCipher usage found", severity: "info", description: "Confirm the key comes from the Keystore/Keychain, not a literal." });
    }
    return out;
  },
});
