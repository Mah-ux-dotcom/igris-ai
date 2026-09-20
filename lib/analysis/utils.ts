// Shared deterministic analysis utilities

export interface UrlInfo {
  url: string;
  protocol: string;
  hostname: string;
  path: string;
  isIp: boolean;
  port: string | null;
  subdomains: string[];
  tld: string;
  query: string;
  fragment: string;
  // Userinfo (the "user[:pass]@" portion before the hostname), if present.
  // The URL spec resolves the ACTUAL hostname correctly regardless of what
  // this contains, but a userinfo that looks like a domain/brand name is a
  // classic visual-deception technique (e.g. https://microsoft.com@evil.example/).
  username: string;
}

export function parseUrl(raw: string): UrlInfo | null {
  try {
    let urlStr = raw.trim();
    if (!urlStr.match(/^https?:\/\//i)) {
      urlStr = 'http://' + urlStr;
    }
    const u = new URL(urlStr);
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(u.hostname) || u.hostname.includes(':');
    const parts = u.hostname.split('.');
    const subdomains = parts.length > 2 ? parts.slice(0, -2) : [];
    const tld = parts.length > 1 ? parts[parts.length - 1] : '';
    return {
      url: u.href,
      protocol: u.protocol,
      hostname: u.hostname.replace(/^www\./, ''),
      path: u.pathname,
      isIp,
      port: u.port || null,
      subdomains,
      tld,
      query: u.search,
      fragment: u.hash,
      username: u.username,
    };
  } catch {
    return null;
  }
}

export function extractUrls(text: string): string[] {
  const regex = /https?:\/\/[^\s<>"')\]]+|www\.[^\s<>"')\]]+|\b[a-z0-9-]+\.(?:com|net|org|io|co|xyz|info|biz|ru|cn|tk|ml|ga|cf|cc|top|click|link|zip|review|country|stream|download|loan|work|men|party|tk|gq|cf|ml|racing|date|trade|cam|bid|win|cricket|faith|accountant|science|site|online|store|tech|club|space|website|live|news|blog|world|ninja|fun|icu|host|press|pub|rest|run|sh|dev|app|page|tools|cloud|media|design|zone|today|solutions|services|agency|digital|global|network|systems|software)\b/gi;
  return Array.from(new Set(text.match(regex) || []));
}

export function extractEmails(text: string): string[] {
  const regex = /[\w.+-]+@[\w-]+\.[\w.-]+/g;
  return Array.from(new Set(text.match(regex) || []));
}

export function levenshtein(a: string, b: string): number {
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

const BRANDS = [
  'google', 'microsoft', 'apple', 'amazon', 'paypal', 'stripe',
  'linkedin', 'facebook', 'instagram', 'twitter', 'outlook',
  'office365', 'docusign', 'dropbox', 'adobe', 'netflix',
  'bankofamerica', 'wellsfargo', 'chase', 'citibank', 'hsbc',
  'americanexpress', 'visa', 'mastercard', 'fedex', 'ups', 'dhl',
  'wellsfargo', 'barclays', 'santander', 'wise', 'revolut',
];

export function detectBrandImpersonation(hostname: string): { brand: string; distance: number } | null {
  const clean = hostname.replace(/^www\./, '').split('.')[0].toLowerCase();
  for (const brand of BRANDS) {
    if (clean === brand) return null;
    if (clean.includes(brand) && clean !== brand) {
      return { brand, distance: levenshtein(clean, brand) };
    }
    const distance = levenshtein(clean, brand);
    if (distance > 0 && distance <= 2 && clean.length >= 3) {
      return { brand, distance };
    }
  }
  return null;
}

const SUSPICIOUS_TLDS = ['tk', 'ml', 'ga', 'cf', 'gq', 'top', 'click', 'zip', 'review', 'country', 'stream', 'download', 'loan', 'work', 'men', 'party', 'racing', 'date', 'trade', 'cam', 'bid', 'win', 'cricket', 'faith', 'accountant', 'science'];

export function isSuspiciousTld(tld: string): boolean {
  return SUSPICIOUS_TLDS.includes(tld.toLowerCase());
}

const URGENCY_PHRASES = [
  'urgent', 'immediately', 'asap', 'critical', 'action required',
  'account suspended', 'account will be closed', 'verify your account',
  'confirm your', 'final notice', 'last warning', 'deadline',
  'within 24 hours', 'within 48 hours', 'act now', 'don\'t lose',
  'your account has been', 'security alert', 'unusual activity',
  'limited time', 'expires', 'verify immediately',
];

export function detectUrgency(text: string): string[] {
  const lower = text.toLowerCase();
  return URGENCY_PHRASES.filter((p) => lower.includes(p));
}

const FINANCIAL_PHRASES = [
  'wire transfer', 'bank transfer', 'payment', 'invoice', 'fund transfer',
  'account number', 'routing number', 'iban', 'swift', 'bitcoin',
  'cryptocurrency', 'gift card', 'paypal', 'western union',
  'moneygram', 'new account details', 'updated bank details',
  'change of payment', 'beneficiary', 'sort code',
  'transfer funds', 'wire funds', 'send money', 'pay now',
  'overdue invoice', 'outstanding payment',
];

export function detectFinancialRequests(text: string): string[] {
  const lower = text.toLowerCase();
  return FINANCIAL_PHRASES.filter((p) => lower.includes(p));
}

const CREDENTIAL_PHRASES = [
  'password', 'verify your password', 'enter your password',
  'login credentials', 'sign in', 'log in', 'authenticate',
  'confirm your identity', 'verify your email',
  'account verification', 'security check',
  'enter your code', 'otp', 'two-factor', '2fa',
  'reset your password', 'update your password',
];

export function detectCredentialRequests(text: string): string[] {
  const lower = text.toLowerCase();
  return CREDENTIAL_PHRASES.filter((p) => lower.includes(p));
}

const IMPERSONATION_PHRASES = [
  'i am the ceo', 'this is the ceo', 'from the ceo',
  'i am your boss', 'this is your manager',
  'on behalf of', 'assistant to', 'executive',
  'board member', 'chairman', 'cfo', 'coo', 'cto',
  'i\'m in a meeting', 'i can\'t talk right now',
  'i need you to', 'can you do me a favor',
  'i need a quick favor', 'urgent request from',
];

export function detectImpersonation(text: string): string[] {
  const lower = text.toLowerCase();
  return IMPERSONATION_PHRASES.filter((p) => lower.includes(p));
}

export function countExcessiveLinks(text: string): boolean {
  const urls = extractUrls(text);
  return urls.length > 5;
}

export function hasRedirectParam(url: string): boolean {
  const lower = url.toLowerCase();
  const redirectParams = ['redirect=', 'url=', 'next=', 'goto=', 'return=', 'continue=', 'dest=', 'destination=', 'redir='];
  return redirectParams.some((p) => lower.includes(p));
}

export function hasAtInUrl(url: string): boolean {
  try {
    const u = new URL(url);
    return u.href.includes('@') && !u.href.startsWith('mailto:');
  } catch {
    return url.includes('@');
  }
}

export function hasEncodedChars(url: string): boolean {
  const encoded = url.match(/%[0-9a-f]{2}/gi) || [];
  return encoded.length > 5;
}

export function hasShortener(url: string): boolean {
  const shorteners = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly', 'rebrand.ly', 'shorturl.at', 'cutt.ly'];
  // Match against the actual hostname, not a raw substring of the whole
  // URL — a naive .includes('t.co') check matches "t.co" inside completely
  // unrelated hostnames like "microsoft.com" ("...sof-t.co-m...").
  try {
    const withProto = /^https?:\/\//i.test(url) ? url : `http://${url}`;
    const hostname = new URL(withProto).hostname.replace(/^www\./i, '').toLowerCase();
    return shorteners.some((s) => hostname === s || hostname.endsWith(`.${s}`));
  } catch {
    return false;
  }
}

export function detectAiGeneratedText(text: string): string[] {
  const signals: string[] = [];
  const lower = text.toLowerCase();

  const aiPhrases = [
    'i hope this email finds you well',
    'i am writing to inform you',
    'please be advised that',
    'kindly note that',
    'should you have any questions',
    'do not hesitate to',
    'i would like to bring to your attention',
    'furthermore', 'moreover', 'in addition to',
    'it has come to my attention',
    'i am reaching out to',
    'dear valued',
    'this communication is intended solely',
  ];

  const matches = aiPhrases.filter((p) => lower.includes(p));
  if (matches.length >= 2) signals.push('Multiple formulaic/AI-typical phrases detected');

  const sentences = text.split(/[.!?]+/).filter((s) => s.trim().length > 20);
  if (sentences.length > 3) {
    const avgLen = sentences.reduce((s, c) => s + c.trim().split(/\s+/).length, 0) / sentences.length;
    if (avgLen > 22) signals.push('Uniform sentence structure consistent with AI-generated text');
  }

  if (!text.includes('!') && !text.includes('?') && text.length > 100) {
    signals.push('Absence of natural punctuation variation');
  }

  return signals;
}

export function detectEmojis(text: string): number {
  const emojiRegex = /[\u{1F600}-\u{1F64F}\u{1F300}-\u{1F5FF}\u{1F680}-\u{1F6FF}\u{1F1E0}-\u{1F1FF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/gu;
  return (text.match(emojiRegex) || []).length;
}

export function hasShortenedUrl(url: string): boolean {
  return hasShortener(url);
}

export function isPunycode(hostname: string): boolean {
  return hostname.includes('xn--');
}
