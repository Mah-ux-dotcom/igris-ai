// Link-specific contextual intelligence primitives. Separate from
// lib/analysis/utils.ts (whose exported functions remain byte-for-byte
// unchanged and are still used, as before, by Email and Text) and from
// lib/analysis/email-intelligence.ts (Email's own module, untouched).

// --- Private / local / loopback address detection ---------------------------
export function isPrivateOrLocalHost(hostname: string, isIp: boolean): boolean {
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.localhost')) return true;

  if (!isIp) return false;

  const v4 = lower.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (v4) {
    const a = parseInt(v4[1], 10);
    const b = parseInt(v4[2], 10);
    if (a === 127) return true; // loopback
    if (a === 10) return true; // private
    if (a === 172 && b >= 16 && b <= 31) return true; // private
    if (a === 192 && b === 168) return true; // private
    if (a === 169 && b === 254) return true; // link-local
    if (a === 0) return true; // "this network"
    return false;
  }

  // Rough IPv6 loopback / unique-local / link-local recognition.
  if (lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) return true;

  return false;
}

// --- Userinfo deception -------------------------------------------------------
// https://microsoft.com@evil.example/login — the ACTUAL hostname (evil.example)
// is already parsed correctly by the URL spec; the deception is a human-eye
// trick where the userinfo portion looks like the real destination.
const KNOWN_BRAND_HINTS = [
  'microsoft', 'google', 'apple', 'amazon', 'paypal', 'stripe', 'linkedin',
  'facebook', 'instagram', 'twitter', 'outlook', 'office365', 'docusign',
  'dropbox', 'adobe', 'netflix', 'bankofamerica', 'wellsfargo', 'chase',
  'citibank', 'hsbc', 'americanexpress', 'visa', 'mastercard', 'fedex',
  'ups', 'dhl', 'barclays', 'santander', 'wise', 'revolut',
];

export interface UserinfoDeception {
  present: boolean;
  looksLikeDomainOrBrand: boolean;
  value: string;
}

export function detectUserinfoDeception(username: string): UserinfoDeception {
  if (!username) return { present: false, looksLikeDomainOrBrand: false, value: '' };
  const decoded = (() => {
    try { return decodeURIComponent(username); } catch { return username; }
  })();
  const lower = decoded.toLowerCase();
  const looksLikeDomainOrBrand = /\./.test(decoded) || KNOWN_BRAND_HINTS.some((b) => lower.includes(b));
  return { present: true, looksLikeDomainOrBrand, value: decoded };
}

// --- Bounded apex computation (approximation, not a full Public Suffix List) --
// A small set of common multi-part public suffixes so "example.co.uk" isn't
// misread as apex label "co" — this is a deliberately bounded heuristic, not
// a complete registrable-domain resolver.
const MULTI_PART_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'co.jp', 'co.in', 'co.za',
  'com.au', 'com.br', 'com.cn', 'com.mx', 'co.nz', 'com.sg',
]);

export interface HostnameApex {
  apexLabel: string; // the brand-bearing label of the actual registrable-ish domain
  apexDomain: string; // apexLabel + suffix
  subdomainLabels: string[]; // everything BEFORE the apex — the deceivable part
}

export function computeApex(hostname: string): HostnameApex {
  const labels = hostname.toLowerCase().split('.').filter(Boolean);
  if (labels.length <= 2) {
    return {
      apexLabel: labels[0] || '',
      apexDomain: hostname,
      subdomainLabels: [],
    };
  }
  const lastTwo = labels.slice(-2).join('.');
  const suffixLabelCount = MULTI_PART_SUFFIXES.has(lastTwo) ? 3 : 2;
  const apexLabels = labels.slice(-suffixLabelCount);
  const subdomainLabels = labels.slice(0, -suffixLabelCount);
  return {
    apexLabel: apexLabels[0] || '',
    apexDomain: apexLabels.join('.'),
    subdomainLabels,
  };
}

// --- Bounded typosquat detection on the apex label only ----------------------
const BRANDS = [
  'google', 'microsoft', 'apple', 'amazon', 'paypal', 'stripe',
  'linkedin', 'facebook', 'instagram', 'twitter', 'outlook',
  'office365', 'docusign', 'dropbox', 'adobe', 'netflix',
  'bankofamerica', 'wellsfargo', 'chase', 'citibank', 'hsbc',
  'americanexpress', 'visa', 'mastercard', 'fedex', 'ups', 'dhl',
  'barclays', 'santander', 'wise', 'revolut',
];

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      if (a[i - 1] === b[j - 1]) dp[i][j] = dp[i - 1][j - 1];
      else dp[i][j] = 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

export interface TyposquatResult {
  brand: string;
  distance: number;
}

// Bounded: only compares against the computed APEX label (the actual
// registrable owner, not an arbitrary substring of the full hostname), and
// the allowed edit distance scales with brand length instead of a flat
// magic number, so short brands ("wise") require a near-exact typo rather
// than matching anything within 2 edits of a 4-letter string.
export function detectTyposquatApex(apexLabel: string): TyposquatResult | null {
  const clean = apexLabel.toLowerCase();
  if (!clean || clean.length < 3) return null;

  for (const brand of BRANDS) {
    if (clean === brand) return null; // exact match on the real apex = legitimate
  }
  for (const brand of BRANDS) {
    const lengthDiff = Math.abs(clean.length - brand.length);
    if (lengthDiff > 2) continue;
    const maxDistance = brand.length <= 5 ? 1 : 2;
    const distance = levenshtein(clean, brand);
    if (distance > 0 && distance <= maxDistance) {
      return { brand, distance };
    }
  }
  return null;
}

// --- Deceptive brand placement in a NON-apex (subdomain) position ------------
// https://microsoft.com.evil.example/ — the real registrable domain is
// evil.example (computeApex gets this right), but "microsoft.com" is placed
// as a subdomain sequence specifically to fool a left-to-right human read.
// This is a distinct, arguably stronger signal than apex typosquatting: it
// isn't a spelling mistake, it's a deliberate placement trick.
export interface DeceptiveSubdomainResult {
  brand: string;
  strong: boolean; // true = exact brand(.tld) sequence as subdomain; false = brand substring within a subdomain label
}

export function detectDeceptiveBrandSubdomain(apex: HostnameApex): DeceptiveSubdomainResult | null {
  if (apex.subdomainLabels.length === 0) return null;
  const joined = apex.subdomainLabels.join('.');

  for (const brand of BRANDS) {
    if (apex.apexLabel === brand) continue; // legitimate — this brand actually owns the apex
    if (apex.subdomainLabels.includes(brand) || joined === brand || joined.startsWith(`${brand}.`)) {
      return { brand, strong: true };
    }
  }
  // Weaker: a brand name appears as a substring within a subdomain label
  // (e.g. "microsoft-support.evil.example") without being an exact label.
  for (const brand of BRANDS) {
    if (apex.apexLabel === brand) continue;
    if (apex.subdomainLabels.some((l) => l !== brand && l.includes(brand))) {
      return { brand, strong: false };
    }
  }
  return null;
}

// --- Credential/login-styled path ---------------------------------------------
const CREDENTIAL_PATH_TOKENS = ['login', 'signin', 'sign-in', 'verify', 'account', 'password', 'secure', 'wallet', 'auth', 'confirm', 'update'];

export function isCredentialStyledPath(path: string): boolean {
  const lower = path.toLowerCase();
  return CREDENTIAL_PATH_TOKENS.some((t) => lower.includes(t));
}

// --- Encoding / obfuscation ---------------------------------------------------
export function hasDoubleEncoding(url: string): boolean {
  return /%25[0-9a-f]{2}/i.test(url);
}
