// Text/message-specific contextual intelligence, layered on top of the
// generic patterns in lib/analysis/shared-intelligence.ts. Neither file is
// imported by Email or Link.

function matchPhrases(text: string, phrases: string[]): string[] {
  const lower = text.toLowerCase();
  return phrases.filter((p) => lower.includes(p));
}

// --- OTP / MFA relay request --------------------------------------------------
// Legitimate services NEVER ask a user to read a one-time code back to them.
// A message that MENTIONS a code (e.g. "your code is 123456") is neutral —
// but a message that ASKS the recipient to relay/share/confirm a code is one
// of the most reliable known account-takeover social-engineering patterns.
const OTP_RELAY_PHRASES = [
  'read me the code', 'read us the code', 'share the code', 'share your code',
  'send me the code', 'send us the code', "what's the code", 'what is the code',
  'provide the code you received', 'tell me the code', 'give me the code',
  'confirm the code you received', 'read out the verification code',
  'reply with the code', 'text me the code',
];

// A fixed phrase list can't cover every real phrasing of a relay request
// ("reply to this message with the 6-digit verification code that was just
// sent to your phone" contains none of the literal phrases above). This
// bounded regex instead recognizes the underlying grammatical pattern: a
// relay-style verb followed, within the same clause, by a reference to a
// code/OTP/PIN.
const OTP_RELAY_REQUEST_REGEX: RegExp[] = [
  /\b(reply|respond|send|text|give|share|provide|confirm|read)\b[^.?!]{0,50}\b(code|otp|pin|passcode)\b/i,
  /\bwhat(?:'s| is)\b[^.?!]{0,20}\b(code|otp|pin)\b/i,
];

// If the message is warning the recipient NOT to share a code (the same
// words a phishing request would use, but negated), it's security guidance,
// not a relay request — checked before the request patterns above.
const OTP_RELAY_NEGATION_REGEX: RegExp[] = [
  /\b(never|do not|don'?t|should not|shouldn'?t)\b[^.?!]{0,40}\b(share|give|provide|send|tell)\b[^.?!]{0,40}\b(code|otp|pin|passcode)\b/i,
  /\bwill never ask\b[^.?!]{0,40}\b(code|otp|pin|passcode)\b/i,
];

export function detectOtpRelayRequest(text: string): string[] {
  const negated = OTP_RELAY_NEGATION_REGEX.some((re) => re.test(text));
  if (negated) return [];

  const matches = matchPhrases(text, OTP_RELAY_PHRASES);
  for (const re of OTP_RELAY_REQUEST_REGEX) {
    const m = text.match(re);
    if (m) matches.push(m[0].trim());
  }
  return Array.from(new Set(matches));
}

// A bare mention of a code/OTP without a relay request is neutral —
// e.g. an actual legitimate one-time-passcode SMS. Not scored as risk.
const OTP_MENTION_PHRASES = ['verification code', 'one-time code', 'one-time passcode', 'otp', 'security code'];
export function detectOtpMention(text: string): string[] {
  return matchPhrases(text, OTP_MENTION_PHRASES);
}

// --- Prize / reward / lottery scam --------------------------------------------
const PRIZE_CLAIM_PHRASES = [
  'you have won', "you've won", 'you have been selected', "you've been selected",
  'claim your prize', 'claim your reward', 'lottery winner', 'selected as a winner',
  'congratulations you have been selected', 'you are a winner', 'free gift card',
  'you have been chosen', 'winning notification',
];

const FEE_REQUEST_PHRASES = [
  'processing fee', 'shipping fee', 'small fee to claim', 'redemption fee',
  'administration fee', 'release fee', 'customs fee', 'pay a fee to claim',
  'pay to receive your prize', 'send a fee',
];

export function detectPrizeClaim(text: string): string[] {
  return matchPhrases(text, PRIZE_CLAIM_PHRASES);
}

export function detectFeeRequest(text: string): string[] {
  return matchPhrases(text, FEE_REQUEST_PHRASES);
}

// --- Requests for sensitive personal information -----------------------------
const SENSITIVE_INFO_TOKENS = [
  'social security number', 'ssn', 'card number', 'cvv', 'pin number',
  'date of birth', "driver's license", 'passport number', 'bank account number',
];

const INFO_REQUEST_FRAMING_PHRASES = [
  'please provide your', 'send us your', 'confirm your', 'we need your',
  'kindly provide', 'reply with your', 'text us your',
];

export function detectSensitiveInfoTokens(text: string): string[] {
  return matchPhrases(text, SENSITIVE_INFO_TOKENS);
}

export function detectInfoRequestFraming(text: string): string[] {
  return matchPhrases(text, INFO_REQUEST_FRAMING_PHRASES);
}

// --- Coercion / threat language ------------------------------------------------
const COERCION_PHRASES = ['you must', 'you have to', 'required to', 'no choice', 'will be terminated', 'will be locked', 'will be deleted', 'legal action will be taken', 'you will be arrested', 'a warrant has been issued'];

export function detectCoercion(text: string): string[] {
  return matchPhrases(text, COERCION_PHRASES);
}
