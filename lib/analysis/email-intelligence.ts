// Email-specific contextual intelligence primitives.
//
// These detectors are intentionally SEPARATE from lib/analysis/utils.ts.
// utils.ts is shared by the Text/Link/File scanners and must not change
// behavior for them. Everything here is additive and only consumed by
// lib/analysis/email.ts.
//
// Design principle: a bare keyword (e.g. "password", "cfo") is only ever
// treated as a weak, low-weight "mention" signal. Meaningful risk requires
// a genuine contextual pattern (an authority claim, a direct action
// request, a credential-harvesting directive, a payment-destination
// change, etc.) — and those patterns are still combined with reinforcing
// signals (urgency, secrecy, a login-styled URL) before they escalate.

export interface SenderFields {
  displayName: string | null;
  address: string;
  domain: string;
}

// "David Chen <ceo@davidson-corp.com>" or bare "ceo@davidson-corp.com"
export function parseSenderField(raw: string): SenderFields {
  const trimmed = (raw || '').trim();
  const angleMatch = trimmed.match(/^(.*)<([^>]+)>$/);
  const address = (angleMatch ? angleMatch[2] : trimmed).trim().toLowerCase();
  const displayName = angleMatch ? angleMatch[1].trim().replace(/^["']|["']$/g, '') || null : null;
  const domainMatch = address.match(/@([\w.-]+)/);
  return {
    displayName,
    address,
    domain: domainMatch ? domainMatch[1].toLowerCase() : '',
  };
}

export const FREEMAIL_DOMAINS = [
  'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'protonmail.com',
  'aol.com', 'icloud.com', 'mail.com', 'gmx.com', 'yandex.com', 'zoho.com',
];

export function isFreemailDomain(domain: string): boolean {
  return FREEMAIL_DOMAINS.includes(domain.toLowerCase());
}

function matchPhrases(text: string, phrases: string[]): string[] {
  const lower = text.toLowerCase();
  return phrases.filter((p) => lower.includes(p));
}

// --- Executive authority claims ------------------------------------------
// A "mention" (bare "CFO", "the board", "executive") is NOT evidence of
// impersonation. Only a first-person/authority CLAIM counts.

const AUTHORITY_CLAIM_PATTERNS: RegExp[] = [
  /\bi am the (ceo|cfo|coo|cto|president|chairman|director|controller)\b/i,
  /\bi'?m the (ceo|cfo|coo|cto|president|chairman|director|controller)\b/i,
  /\bthis is (the |your )?(ceo|cfo|coo|cto|president|chairman|manager|boss|controller)\b/i,
  /\bon behalf of (the )?(ceo|cfo|coo|cto|president|chairman|board)\b/i,
  /\bas (the |your )?(ceo|cfo|coo|cto|president|chairman)[,\s]/i,
  /\bspeaking as (the )?(ceo|cfo|coo|cto|president|chairman)\b/i,
];

const TITLE_TOKENS = ['ceo', 'cfo', 'coo', 'cto', 'chairman', 'president', 'controller', 'executive director'];

export function detectAuthorityClaims(text: string): string[] {
  const matches: string[] = [];
  for (const re of AUTHORITY_CLAIM_PATTERNS) {
    const m = text.match(re);
    if (m) matches.push(m[0].trim());
  }
  return matches;
}

// A signature block that claims to BE an executive (e.g. a sign-off line
// that is *just* "Chief Executive Officer" or "CEO") is a first-person
// identity assertion, structurally equivalent to "I am the CEO" — unlike a
// mid-message MENTION of an executive title, which is not evidence of
// impersonation. Only whole-line matches count, so an ordinary sentence
// like "Our CFO and COO approved the budget." never matches here.
const SIGNATURE_TITLE_LINE_PATTERNS: RegExp[] = [
  /^chief executive officer$/i,
  /^chief financial officer$/i,
  /^chief operating officer$/i,
  /^chief technology officer$/i,
  /^ceo$/i,
  /^cfo$/i,
  /^coo$/i,
  /^cto$/i,
  /^president$/i,
  /^chairman$/i,
];

export function detectSignatureAuthorityClaim(body: string): string | null {
  const lines = body.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const tail = lines.slice(-5);
  for (const line of tail) {
    for (const pattern of SIGNATURE_TITLE_LINE_PATTERNS) {
      if (pattern.test(line)) return line;
    }
  }
  return null;
}

// Bare title mentions, word-boundary safe (does NOT match "coordinator",
// "factor", "victory", "history", etc.) — informational only, never a
// risk factor by itself.
export function detectTitleMentions(text: string): string[] {
  const lower = text.toLowerCase();
  const found: string[] = [];
  for (const token of TITLE_TOKENS) {
    const re = new RegExp(`\\b${token.replace(/\s+/g, '\\s+')}\\b`, 'i');
    if (re.test(lower)) found.push(token);
  }
  const bareExecMatch = /\bexecutive\b/i.test(lower) || /\bboard member\b/i.test(lower);
  if (bareExecMatch && !found.includes('executive')) found.push('executive');
  return found;
}

// --- Action requests -------------------------------------------------------
const ACTION_REQUEST_PHRASES = [
  'i need you to', 'can you do me a favor', 'i need a quick favor',
  'please process', 'please send', 'please transfer', 'please wire',
  'process this payment', 'process the payment', 'send this payment',
  'approve this payment', 'i need this done', 'handle this for me',
  'take care of this immediately', 'can you handle this',
];

export function detectActionRequests(text: string): string[] {
  return matchPhrases(text, ACTION_REQUEST_PHRASES);
}

// --- Secrecy / bypass-verification signals ---------------------------------
const SECRECY_PHRASES = [
  'do not call', "don't call", 'cannot talk right now', "can't talk right now",
  'confidential', 'keep this between us', 'do not discuss this with anyone',
  "don't discuss this with", 'do not tell anyone', "don't tell anyone",
  "i'm in a meeting", 'i am in a meeting', 'i am currently in a meeting',
  'do not mention this', 'without informing', 'do not cc',
  'keep this quiet', 'this stays between us', 'needs to remain confidential',
  'needs to stay confidential', 'no one else needs to know', 'nobody else needs to know',
  "i'll explain later", 'i will explain later',
];

// Phrase lists can never enumerate every paraphrase of "don't tell anyone" /
// "keep this quiet" — these bounded regexes catch the common grammatical
// shapes (verb + a short same-clause gap + "anyone"/"the team"/etc.) without
// resorting to an unbounded wildcard that could span unrelated sentences.
const SECRECY_REGEX: RegExp[] = [
  /\bdon'?t\s+(tell|mention|inform|loop in|cc)\b[^.?!]{0,20}\b(anyone|anybody|the team|others|him|her|them)\b/i,
  /\bdo not\s+(tell|mention|inform|loop in|cc)\b[^.?!]{0,20}\b(anyone|anybody|the team|others|him|her|them)\b/i,
  /\bkeep\s+(this|it)\s+(quiet|confidential|between us|private)\b/i,
  /\bthis\s+(needs to|should|must)\s+(stay|remain)\s+(confidential|private|between us|quiet)\b/i,
];

export function detectSecrecySignals(text: string): string[] {
  const phraseMatches = matchPhrases(text, SECRECY_PHRASES);
  const regexMatches: string[] = [];
  for (const re of SECRECY_REGEX) {
    const m = text.match(re);
    if (m) regexMatches.push(m[0].trim());
  }
  return Array.from(new Set([...phraseMatches, ...regexMatches]));
}

// --- Financial / BEC ---------------------------------------------------------
const DESTINATION_CHANGE_PHRASES = [
  'new bank account', 'new account details', 'updated bank details',
  'change of payment', 'changed payment details', 'updated payment details',
  'new payment details', 'beneficiary has changed', 'new beneficiary',
  'updated banking information', 'new banking details',
];

const FINANCIAL_STRONG_PHRASES = [
  'wire transfer', 'wire the funds', 'wire the money', 'process the payment',
  'process this payment', 'process a wire transfer', 'send the funds',
  'send funds', 'transfer funds', 'transfer the funds', 'send payment to',
  'initiate a transfer', 'release the payment',
];

// A fixed phrase list can't cover every way of saying "move this specific
// amount of money" (e.g. "wire $48,000", "transfer €10,000 today"). These
// bounded regexes catch the verb-plus-amount grammatical pattern, which is
// the actual structural signal of a concrete transfer instruction.
const FINANCIAL_STRONG_REGEX: RegExp[] = [
  /\bwire\s+(\$|usd|eur|gbp)?\s?[\d][\d,]*/i,
  /\btransfer\s+(\$|usd|eur|gbp)?\s?[\d][\d,]*/i,
  /\bsend\s+(\$|usd|eur|gbp)?\s?[\d][\d,]{2,}\b/i,
];

const FINANCIAL_WEAK_PHRASES = [
  'payment', 'invoice', 'bank transfer', 'account number', 'routing number',
  'iban', 'swift', 'beneficiary', 'sort code', 'outstanding payment',
  'overdue invoice',
];

export function detectDestinationChange(text: string): string[] {
  return matchPhrases(text, DESTINATION_CHANGE_PHRASES);
}

export function detectFinancialStrong(text: string): string[] {
  const phraseMatches = matchPhrases(text, FINANCIAL_STRONG_PHRASES);
  const regexMatches: string[] = [];
  for (const re of FINANCIAL_STRONG_REGEX) {
    const m = text.match(re);
    if (m) regexMatches.push(m[0].trim());
  }
  return Array.from(new Set([...phraseMatches, ...regexMatches]));
}

export function detectFinancialWeak(text: string): string[] {
  return matchPhrases(text, FINANCIAL_WEAK_PHRASES);
}

// A specific, precise monetary figure (as opposed to a vague "process the
// payment") is itself a distinguishing marker of a concrete fraud attempt —
// real BEC lures name an exact amount. Only fires on amounts >= 1000 so an
// ordinary "$50 reimbursement" mention doesn't count as aggravating.
export function detectLargeMonetaryAmount(text: string): string | null {
  const matches = text.match(/[$€£]\s?\d{1,3}(?:,\d{3})+(?:\.\d{2})?|[$€£]\s?\d{4,}(?:\.\d{2})?|\b(?:usd|eur|gbp)\s?\d{1,3}(?:,\d{3})+\b/gi);
  if (!matches) return null;
  for (const m of matches) {
    const numeric = parseFloat(m.replace(/[^0-9.]/g, ''));
    if (numeric >= 1000) return m.trim();
  }
  return null;
}

// --- Credential phishing ------------------------------------------------------
const CREDENTIAL_NEGATION_PHRASES = [
  'never share your password', 'never give your password', 'never send your password',
  "don't share your password", 'do not share your password',
  'will never ask you for your password', 'will never ask for your password',
  'never ask you to send your password', 'never ask for your password by email',
  'strong passwords', 'password policy', 'routine maintenance',
];

const CREDENTIAL_STRONG_PHRASES = [
  'confirm your password', 'enter your password', 'verify your password',
  're-enter your password', 'reenter your password',
  'enter your credentials', 'verify your credentials', 'provide your credentials',
  'provide your password', 'enter your username and password',
  'sign in using the link', 'sign in below', 'sign in at',
  'log in using the link', 'log in below', 'click here to sign in',
  'click here to verify your account', 'click here to log in',
  'verify your account immediately', 'confirm your account details',
  'update your password now', 'update your payment information',
];

const CREDENTIAL_WEAK_PHRASES = [
  'password', 'sign in', 'log in', 'authenticate', 'confirm your identity',
  'account verification', 'security check', 'otp', 'two-factor', '2fa',
];

export function detectCredentialNegation(text: string): string[] {
  return matchPhrases(text, CREDENTIAL_NEGATION_PHRASES);
}

export function detectCredentialStrong(text: string): string[] {
  return matchPhrases(text, CREDENTIAL_STRONG_PHRASES);
}

export function detectCredentialWeak(text: string): string[] {
  return matchPhrases(text, CREDENTIAL_WEAK_PHRASES);
}

// --- Account-threat language (distinct signal from generic urgency) --------
const ACCOUNT_THREAT_PHRASES = [
  'account will be suspended', 'account has been suspended',
  'account will be closed', 'account will be locked',
  'account has been locked', 'account has been compromised',
  'unusual activity detected', 'unusual sign-in activity',
  'verify your account immediately', 'account will be terminated',
  'your account will be deleted', 'account will be permanently deleted',
];

export function detectAccountThreat(text: string): string[] {
  return matchPhrases(text, ACCOUNT_THREAT_PHRASES);
}

// --- Login-styled URL path (used as a cross-signal bonus, not a duplicate factor) --
const LOGIN_PATH_TOKENS = ['login', 'signin', 'sign-in', 'account', 'verify', 'password', 'secure', 'wallet', 'auth'];

export function isLoginStyledPath(path: string): boolean {
  const lower = path.toLowerCase();
  return LOGIN_PATH_TOKENS.some((t) => lower.includes(t));
}
