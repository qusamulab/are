import { isPlistDict, type PlistDict, type PlistValue } from "./plist.js";

/**
 * Facts from an iOS Info.plist that decide how easily an app's traffic and
 * files can be reached: App Transport Security exceptions, file sharing and
 * custom URL schemes.
 *
 * Reference: Apple, "NSAppTransportSecurity" (Information Property List).
 */

export interface AtsDomain {
  domain: string;
  /** Plain HTTP is allowed for this domain. */
  insecureHttp: boolean;
  /** TLS weaker than the ATS default (1.2 with forward secrecy), as text. */
  weakTls: string[];
}

export interface InfoPlistFacts {
  bundleId?: string;
  /** CFBundlePackageType: "APPL", "XPC!" (extension), "FMWK", "BNDL"… */
  packageType?: string;
  /** ATS is off for every connection that has no exception of its own. */
  arbitraryLoads: boolean;
  /** Narrower switches that are on: web views, media. */
  partialLoads: string[];
  domains: AtsDomain[];
  fileSharing: boolean;
  /** Custom URL schemes other apps can open (and register themselves). */
  urlSchemes: string[];
}

/** Their mere presence, whatever the value, makes iOS 10+ ignore NSAllowsArbitraryLoads. */
const NARROWER_KEYS = ["NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia", "NSAllowsLocalNetworking"];
const PARTIAL_LOADS = NARROWER_KEYS.slice(0, 2);
/** ATS doesn't cover local names, and React Native's template lists localhost: not an exposure. */
const LOCAL_HOST = /^(?:localhost|127\.\d+\.\d+\.\d+|::1)$|\.local$/i;
/** Handled by the system, or claimed by browsers on purpose. */
const STANDARD_SCHEMES = new Set(["http", "https", "mailto", "tel", "sms", "file"]);
const TLS_BELOW_1_2 = /^TLSv1\.[01]$/i;

const isOn = (v: PlistValue | undefined) => v === true || v === 1 || (typeof v === "string" && /^(?:yes|true)$/i.test(v));
const isOff = (v: PlistValue | undefined) => v === false || v === 0 || (typeof v === "string" && /^(?:no|false)$/i.test(v));
const text = (v: PlistValue | undefined) => (typeof v === "string" ? v : undefined);
const list = (v: PlistValue | undefined) => (Array.isArray(v) ? v : []);

/** An exception key under its current name or the ones Xcode 7 betas and third-party SDK guides used. */
function exceptionValue(settings: PlistDict, name: string): PlistValue | undefined {
  return settings[`NSException${name}`] ?? settings[`NSTemporaryException${name}`] ?? settings[`NSThirdPartyException${name}`] ?? settings[`NSTemporaryThirdPartyException${name}`];
}

function atsDomains(value: PlistValue | undefined): AtsDomain[] {
  if (!isPlistDict(value)) return [];
  const out: AtsDomain[] = [];
  for (const [domain, settings] of Object.entries(value)) {
    if (!isPlistDict(settings) || LOCAL_HOST.test(domain)) continue;
    const minimum = text(exceptionValue(settings, "MinimumTLSVersion"));
    const weakTls: string[] = [];
    if (minimum && TLS_BELOW_1_2.test(minimum)) weakTls.push(`allows ${minimum}`);
    if (isOff(exceptionValue(settings, "RequiresForwardSecrecy"))) weakTls.push("no forward secrecy required");
    out.push({ domain, insecureHttp: isOn(exceptionValue(settings, "AllowsInsecureHTTPLoads")), weakTls });
  }
  return out;
}

/** Collect facts from a parsed Info.plist, or null when it isn't a dictionary. */
export function analyzeInfoPlist(plist: PlistValue): InfoPlistFacts | null {
  if (!isPlistDict(plist)) return null;
  const atsValue = plist.NSAppTransportSecurity;
  const ats: PlistDict = isPlistDict(atsValue) ? atsValue : {};
  const narrowed = NARROWER_KEYS.some((k) => ats[k] !== undefined);
  const schemes = list(plist.CFBundleURLTypes)
    .flatMap((t) => (isPlistDict(t) ? list(t.CFBundleURLSchemes) : []))
    .filter((s): s is string => typeof s === "string" && s !== "" && !STANDARD_SCHEMES.has(s.toLowerCase()));
  return {
    bundleId: text(plist.CFBundleIdentifier),
    packageType: text(plist.CFBundlePackageType),
    arbitraryLoads: isOn(ats.NSAllowsArbitraryLoads) && !narrowed,
    partialLoads: PARTIAL_LOADS.filter((k) => isOn(ats[k])),
    domains: atsDomains(ats.NSExceptionDomains),
    fileSharing: isOn(plist.UIFileSharingEnabled),
    urlSchemes: [...new Set(schemes)],
  };
}
