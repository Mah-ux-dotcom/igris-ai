// Generic contextual intelligence primitives shared by the Text and File
// scanners. This is a deliberate, small duplication of the approach proven
// in lib/analysis/email-intelligence.ts (same tiering philosophy: a bare
// keyword is only ever a weak "mention" signal; meaningful risk requires a
// genuine directive/action pattern, and independent signals are combined
// rather than double-counted). It is NOT imported by Email or Link, and
// does not import anything from email-intelligence.ts, so nothing here can
// affect Email's already-verified behavior.

function matchPhrases(text: string, phrases: string[]): string[] {
  const lower = text.toLowerCase();
  return phrases.filter((p) => lower.includes(p));
}

function matchRegexList(text: string, patterns: RegExp[]): string[] {
  const matches: string[] = [];
  for (const re of patterns) {
    const m = text.match(re);
    if (m) matches.push(m[0].trim());
  }
  return matches;
}

// --- Authority / identity claims -------------------------------------------
const AUTHORITY_CLAIM_PATTERNS: RegExp[] = [
  /\bi am the (ceo|cfo|coo|cto|president|chairman|director|controller|manager|owner)\b/i,
  /\bi'?m the (ceo|cfo|coo|cto|president|chairman|director|controller|manager|owner)\b/i,
  /\bthis is (the |your )?(ceo|cfo|coo|cto|president|chairman|manager|boss|controller|bank|support team)\b/i,
  /\bon behalf of (the )?(ceo|cfo|coo|cto|president|chairman|board)\b/i,
  /\bi'?m calling from (your bank|the bank|support|customer service|the fraud department|amazon|paypal|microsoft support)\b/i,
];

export function detectAuthorityClaims(text: string): string[] {
  return matchRegexList(text, AUTHORITY_CLAIM_PATTERNS);
}

const TITLE_TOKENS = ['ceo', 'cfo', 'coo', 'cto', 'chairman', 'president', 'controller'];

export function detectTitleMentions(text: string): string[] {
  const lower = text.toLowerCase();
  const found: string[] = [];
  for (const token of TITLE_TOKENS) {
    if (new RegExp(`\\b${token}\\b`, 'i').test(lower)) found.push(token);
  }
  return found;
}

// --- Action requests ---------------------------------------------------------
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

// --- Secrecy / bypass-verification -----------------------------------------
const SECRECY_PHRASES = [
  'do not call', "don't call", 'cannot talk right now', "can't talk right now",
  'confidential', 'keep this between us', 'do not discuss this with anyone',
  "don't discuss this with", 'do not tell anyone', "don't tell anyone",
  'do not mention this', 'without informing', 'do not cc',
  'keep this quiet', 'this stays between us', 'needs to remain confidential',
  'needs to stay confidential', 'no one else needs to know', 'nobody else needs to know',
  'do not tell your bank', "don't tell your bank", 'stay on the line',
  'do not hang up', "don't hang up",
];

const SECRECY_REGEX: RegExp[] = [
  /\bdon'?t\s+(tell|mention|inform|loop in|cc)\b[^.?!]{0,20}\b(anyone|anybody|the team|others|him|her|them)\b/i,
  /\bdo not\s+(tell|mention|inform|loop in|cc)\b[^.?!]{0,20}\b(anyone|anybody|the team|others|him|her|them)\b/i,
  /\bkeep\s+(this|it)\s+(quiet|confidential|between us|private)\b/i,
];

export function detectSecrecySignals(text: string): string[] {
  return Array.from(new Set([...matchPhrases(text, SECRECY_PHRASES), ...matchRegexList(text, SECRECY_REGEX)]));
}

// --- Financial / fraud -------------------------------------------------------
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
  'initiate a transfer', 'release the payment', 'buy gift cards', 'gift card codes',
  'send the gift card', 'purchase a gift card', 'load the gift card',
];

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
  return Array.from(new Set([...matchPhrases(text, FINANCIAL_STRONG_PHRASES), ...matchRegexList(text, FINANCIAL_STRONG_REGEX)]));
}

export function detectFinancialWeak(text: string): string[] {
  return matchPhrases(text, FINANCIAL_WEAK_PHRASES);
}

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
  'never ask for your pin', 'never ask you to share', 'will never call you asking for',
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
  'provide your pin', 'provide your card number', 'provide your ssn',
  'provide your social security number', 'read me the code', 'read us the code',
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

// --- Account-threat language -------------------------------------------------
const ACCOUNT_THREAT_PHRASES = [
  'account will be suspended', 'account has been suspended',
  'account will be closed', 'account will be locked',
  'account has been locked', 'account has been compromised',
  'unusual activity detected', 'unusual sign-in activity',
  'verify your account immediately', 'account will be terminated',
  'your account will be deleted', 'account will be permanently deleted',
  'your card has been blocked', 'card will be blocked',
];

export function detectAccountThreat(text: string): string[] {
  return matchPhrases(text, ACCOUNT_THREAT_PHRASES);
}

// --- Escalating dimension bonus ---------------------------------------------
// Severity should scale with the NUMBER of independent, structurally
// distinct dimensions reinforcing a core pattern, not with keyword count.
// Marginal weight increases per additional dimension, reflecting that a
// fully-loaded combination is disproportionately more indicative of a real
// attack than any single dimension alone.
const REINFORCEMENT_INCREMENTS = [10, 12, 14, 16];

export function reinforcementBonus(dimensionCount: number): number {
  return REINFORCEMENT_INCREMENTS.slice(0, dimensionCount).reduce((s, w) => s + w, 0);
}
