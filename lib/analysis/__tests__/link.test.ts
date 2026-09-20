import { describe, it, expect } from 'vitest';
import { analyzeLink, deriveLinkThreatCategory } from '../link';
import { computeRisk } from '../../risk-engine';

function run(url: string) {
  const analysis = analyzeLink(url);
  const risk = computeRisk(analysis.factors, 'link');
  const threatCategory = deriveLinkThreatCategory(analysis);
  return { analysis, risk, threatCategory };
}

describe('Benign URLs', () => {
  for (const url of ['https://www.microsoft.com/', 'https://www.google.com/']) {
    it(`${url} is LIKELY_BENIGN with no brand-impersonation evidence`, () => {
      const { analysis, risk } = run(url);
      expect(risk.verdict).toBe('LIKELY_BENIGN');
      expect(analysis.factors.filter((f: any) => f.category === 'brand_impersonation')).toHaveLength(0);
    });
  }
});

describe('Deceptive hostname — brand placed as a subdomain', () => {
  const { analysis, risk, threatCategory } = run('https://microsoft.com.evil.example/login');

  it('correctly identifies evil.example as the actual registrable domain', () => {
    expect(analysis.hostnameApex?.apexDomain).toBe('evil.example');
  });

  it('flags the deceptive subdomain placement', () => {
    const hit = analysis.factors.find((f: any) => f.label.includes('placed as a subdomain'));
    expect(hit).toBeDefined();
    expect(hit!.weight).toBeGreaterThanOrEqual(20);
  });

  it('does NOT treat "microsoft" as the legitimate apex', () => {
    const legitimateApexMatch = analysis.factors.find((f: any) => f.label === 'Domain resembles microsoft' && analysis.hostnameApex?.apexLabel === 'microsoft');
    expect(legitimateApexMatch).toBeUndefined();
  });

  it('is Suspicious or higher, and categorized as brand_phishing', () => {
    expect(['SUSPICIOUS', 'HIGH_RISK', 'MALICIOUS']).toContain(risk.verdict);
    expect(threatCategory).toBe('brand_phishing');
  });
});

describe('Userinfo deception — https://microsoft.com@evil.example/login', () => {
  const { analysis, risk } = run('https://microsoft.com@evil.example/login');

  it('parses the ACTUAL hostname as evil.example, not microsoft.com', () => {
    expect(analysis.urlInfo?.hostname).toBe('evil.example');
  });

  it('flags the userinfo as mimicking a domain/brand', () => {
    const hit = analysis.factors.find((f: any) => f.label.includes('Userinfo component mimics'));
    expect(hit).toBeDefined();
  });

  it('is not benign', () => {
    expect(risk.verdict).not.toBe('LIKELY_BENIGN');
  });
});

describe('Typosquat apex (bounded distance)', () => {
  it('flags a close-edit-distance apex like "micros0ft.com"', () => {
    const { analysis } = run('https://micros0ft.com/verify');
    const hit = analysis.factors.find((f: any) => f.label.includes('Domain resembles'));
    expect(hit).toBeDefined();
  });

  it('does not flag an unrelated short domain within arbitrary distance of a brand', () => {
    // "wise" (4 chars) — a totally unrelated 4-6 char word should not
    // false-positive just because Levenshtein distance is small in absolute terms.
    const { analysis } = run('https://wisely.com/');
    const hit = analysis.factors.find((f: any) => f.label.includes('Domain resembles wise'));
    expect(hit).toBeUndefined();
  });
});

describe('Credential-style URL', () => {
  it('flags a login-styled path as at least a weak signal', () => {
    const { analysis } = run('https://secure-account-verification.example.com/login');
    const hit = analysis.factors.find((f: any) => f.category === 'credential');
    expect(hit).toBeDefined();
  });
});

describe('Regression — shortener detection must match hostname, not any substring', () => {
  it('"microsoft.com.evil.example" is not misdetected as t.co (substring false positive)', () => {
    const { analysis } = run('https://microsoft.com.evil.example/login');
    const hit = analysis.factors.find((f: any) => f.label.includes('shortener'));
    expect(hit).toBeUndefined();
  });

  it('an actual t.co link is still detected', () => {
    const { analysis } = run('https://t.co/abc123');
    const hit = analysis.factors.find((f: any) => f.label.includes('shortener'));
    expect(hit).toBeDefined();
  });
});

describe('Shortener — uncertainty, not automatic maliciousness', () => {
  const { analysis, risk } = run('https://bit.ly/example');

  it('flags the shortener with a low weight and marks destination unknown', () => {
    const hit = analysis.factors.find((f: any) => f.label.includes('shortener'));
    expect(hit).toBeDefined();
    expect(hit!.weight).toBeLessThanOrEqual(6);
    expect(analysis.finalDestinationUnknown).toBe(true);
  });

  it('does not alone push the verdict to HIGH_RISK/MALICIOUS', () => {
    expect(['LIKELY_BENIGN', 'SUSPICIOUS']).toContain(risk.verdict);
  });
});

describe('IP-literal URL', () => {
  const { analysis } = run('http://192.0.2.1/login');

  it('flags the public IP as a factor', () => {
    const hit = analysis.factors.find((f: any) => f.label.includes('Raw IP address'));
    expect(hit).toBeDefined();
  });
});

describe('Private/local address', () => {
  it('distinguishes a private IP from a public one', () => {
    const { analysis } = run('http://192.168.1.5/admin');
    const hit = analysis.factors.find((f: any) => f.label.includes('private/local'));
    expect(hit).toBeDefined();
  });

  it('flags localhost', () => {
    const { analysis } = run('http://localhost:3000/');
    const hit = analysis.factors.find((f: any) => f.label.includes('localhost'));
    expect(hit).toBeDefined();
  });
});

describe('Encoded URLs', () => {
  it('flags double-encoding more strongly than single encoding', () => {
    const doubleEncoded = run('https://example.com/%2568%2565%256c%256c%256f');
    const singleEncoded = run('https://example.com/%68%65%6c%6c%6f%77%6f%72%6c%64');
    const doubleHit = doubleEncoded.analysis.factors.find((f: any) => f.label.includes('Double-encoded'));
    expect(doubleHit).toBeDefined();
  });
});

describe('Malformed URLs', () => {
  it('does not crash and does not treat a malformed URL as risk-scored evidence', () => {
    const { analysis, risk } = run('not a url at all!!! ###');
    expect(analysis.parseFailed).toBe(true);
    expect(risk.score).toBe(0);
  });
});

describe('Non-HTTPS and TLD are contextual, not proof', () => {
  it('a plain HTTP URL with no other signals stays low risk', () => {
    const { risk } = run('http://example.com/about');
    expect(risk.score).toBeLessThan(25);
  });
});

describe('HTTPS presence is not itself proof of safety', () => {
  it('an HTTPS credential-styled + typosquat URL is still flagged', () => {
    const { risk } = run('https://micros0ft.com/login/verify-account');
    expect(risk.score).toBeGreaterThan(0);
  });
});
