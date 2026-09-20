import { describe, it, expect } from 'vitest';
import { analyzeText, deriveTextThreatCategory } from '../text';
import { computeRisk } from '../../risk-engine';

function run(text: string, channel?: string) {
  const analysis = analyzeText(text, channel);
  const risk = computeRisk(analysis.factors, 'text');
  const threatCategory = deriveTextThreatCategory(analysis);
  return { analysis, risk, threatCategory };
}

describe('Benign messages', () => {
  it('a normal meeting confirmation is LIKELY_BENIGN', () => {
    const { risk, threatCategory } = run('Hey, are we still on for lunch tomorrow at noon?');
    expect(risk.verdict).toBe('LIKELY_BENIGN');
    expect(threatCategory).toBe('benign');
  });

  it('"password" alone does not mean phishing', () => {
    const { risk } = run('Can you remind me what the wifi password is?');
    expect(risk.verdict).toBe('LIKELY_BENIGN');
  });

  it('"urgent" alone does not mean phishing', () => {
    const { risk } = run('This is urgent — call me back when you get a chance.');
    expect(risk.verdict).toBe('LIKELY_BENIGN');
  });

  it('a normal security warning about not sharing passwords is not flagged as credential harvesting', () => {
    const { analysis, risk } = run('Reminder: never share your password with anyone, including IT staff.');
    expect(risk.verdict).toBe('LIKELY_BENIGN');
    expect(analysis.factors.filter((f) => f.category === 'credential' && f.weight >= 15)).toHaveLength(0);
  });

  it('a legitimate one-time-code SMS (mention, not relay request) is benign', () => {
    const { risk, analysis } = run('Your verification code is 482913. Do not share this code with anyone.');
    expect(risk.verdict).toBe('LIKELY_BENIGN');
    expect(analysis.otpRelayPhrases).toHaveLength(0);
  });
});

describe('Credential phishing', () => {
  it('flags a direct credential request', () => {
    const { risk, threatCategory } = run('Your account will be suspended. Verify your account immediately by clicking here to verify your account.');
    expect(['SUSPICIOUS', 'HIGH_RISK', 'MALICIOUS']).toContain(risk.verdict);
    expect(threatCategory).toBe('credential_phishing');
  });
});

describe('Account takeover — OTP relay request', () => {
  const { analysis, risk, threatCategory } = run('This is your bank. We detected fraud on your account. Please read us the code we just sent to confirm your identity.');

  it('flags the OTP relay request as a strong signal', () => {
    expect(analysis.otpRelayPhrases.length).toBeGreaterThan(0);
    expect(risk.score).toBeGreaterThanOrEqual(20);
  });

  it('threat category is account_takeover', () => {
    expect(threatCategory).toBe('account_takeover');
  });
});

// Regression: the OTP-relay phrase list originally missed this exact
// realistic phrasing ("reply to this message with the 6-digit verification
// code") because it required a literal match like "reply with the code",
// which never appears verbatim. Fixed by matching the underlying
// grammatical pattern (relay verb + code reference) via a bounded regex,
// with a negation guard so security-warning language ("never share your
// code") is not misread as a request.
describe('Regression — OTP relay request with realistic phrasing', () => {
  const { analysis, risk, threatCategory } = run(
    'URGENT: Your bank account will be suspended within 30 minutes.\n\n' +
    'To prevent the suspension, reply to this message with the 6-digit verification code that was just sent to your phone. ' +
    'Do not contact the bank while this verification is being processed.\n\n' +
    'Failure to provide the code immediately will result in permanent account restrictions.',
    'sms',
  );

  it('detects the relay request even without a literal phrase-list match', () => {
    expect(analysis.otpRelayPhrases.length).toBeGreaterThan(0);
  });

  it('combines with account-threat and urgency for a materially elevated score', () => {
    expect(analysis.accountThreatPhrases.length).toBeGreaterThan(0);
    expect(risk.score).toBeGreaterThanOrEqual(30);
    expect(risk.verdict).not.toBe('LIKELY_BENIGN');
  });

  it('threat category is account_takeover', () => {
    expect(threatCategory).toBe('account_takeover');
  });

  it('a benign security warning using similar vocabulary is still not flagged', () => {
    const benign = run('Security reminder: Never share your password, PIN, or one-time verification code with anyone. Our support team will never ask you to send these details through text message. If you receive a suspicious message, report it to the IT department.');
    expect(benign.analysis.otpRelayPhrases).toHaveLength(0);
    expect(benign.risk.verdict).toBe('LIKELY_BENIGN');
  });
});

describe('Financial scam / payment request', () => {
  it('flags a direct wire request with a changed destination', () => {
    const { risk, threatCategory } = run('Please transfer funds to our new bank account today, the old one is closed.');
    expect(risk.score).toBeGreaterThan(0);
    expect(['financial_scam', 'suspicious']).toContain(threatCategory);
  });
});

describe('Prize / reward scam', () => {
  it('claim + fee request together are flagged strongly', () => {
    const { analysis, risk, threatCategory } = run("Congratulations you have been selected as a winner! Just pay a small processing fee to claim your prize.");
    expect(analysis.prizeSignals.claim.length).toBeGreaterThan(0);
    expect(analysis.prizeSignals.feeRequest.length).toBeGreaterThan(0);
    expect(risk.score).toBeGreaterThanOrEqual(20);
    expect(threatCategory).toBe('prize_scam');
  });

  it('a bare prize mention alone is weak', () => {
    const { risk } = run('You have won a raffle ticket for the school fundraiser, come pick it up anytime.');
    expect(risk.verdict).toBe('LIKELY_BENIGN');
  });
});

describe('Requests for sensitive information', () => {
  it('token + direct framing together are flagged', () => {
    const { risk } = run('We need your social security number to process this. Please provide your social security number by replying to this text.');
    expect(risk.score).toBeGreaterThan(0);
  });
});

describe('Impersonation / BEC-style text scam', () => {
  it('authority claim + financial request + urgency scores meaningfully', () => {
    const { risk, threatCategory } = run("I am the CFO. I need you to wire $50,000 to our new account immediately. Don't mention this to anyone.");
    expect(['HIGH_RISK', 'MALICIOUS']).toContain(risk.verdict);
    expect(threatCategory).toBe('business_email_compromise');
  });
});

describe('Malicious links embedded in messages', () => {
  it('delegates to Link analysis and folds in a suspicious-link factor', () => {
    const { analysis, risk } = run('Your account will be suspended, verify now: https://secure-login.micros0ft.com/verify-account');
    const linkFactor = analysis.factors.find((f) => f.label === 'Message contains a suspicious link');
    expect(linkFactor).toBeDefined();
    expect(risk.score).toBeGreaterThan(0);
  });

  it('an ordinary benign link does not get folded in as suspicious', () => {
    const { analysis } = run('Here is the article I mentioned: https://www.wikipedia.org/wiki/Example');
    const linkFactor = analysis.factors.find((f) => f.label === 'Message contains a suspicious link');
    expect(linkFactor).toBeUndefined();
  });
});

describe('SMS-specific short URL heuristic stays weak', () => {
  it('a short benign-looking URL in SMS does not alone cause high risk', () => {
    const { risk } = run('Pickup ready: https://ex.co/a1', 'sms');
    expect(['LIKELY_BENIGN', 'SUSPICIOUS']).toContain(risk.verdict);
  });
});

describe('Coercion language stays weak standalone', () => {
  it('"you must" alone is weak', () => {
    const { risk } = run('You must submit the form by Friday to complete your registration.');
    expect(risk.verdict).toBe('LIKELY_BENIGN');
  });
});
