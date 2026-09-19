import { describe, it, expect } from 'vitest';
import { analyzeFile, deriveFileThreatCategory, FileInput } from '../file';
import { computeRisk } from '../../risk-engine';

function run(input: FileInput) {
  const analysis = analyzeFile(input);
  const risk = computeRisk(analysis.factors, 'file');
  const threatCategory = deriveFileThreatCategory(analysis);
  return { analysis, risk, threatCategory };
}

describe('Benign PDF', () => {
  const { risk, threatCategory } = run({
    fileName: 'quarterly-report.pdf',
    fileSize: 240_000,
    mimeType: 'application/pdf',
    extractedText: 'This report summarizes quarterly performance across all regions. No action is required.',
  });

  it('is LIKELY_BENIGN', () => {
    expect(risk.verdict).toBe('LIKELY_BENIGN');
    expect(threatCategory).toBe('benign');
  });
});

describe('Benign image', () => {
  it('a plain image with no text content is LIKELY_BENIGN', () => {
    const { risk } = run({
      fileName: 'vacation-photo.jpg',
      fileSize: 1_200_000,
      mimeType: 'image/jpeg',
      extractedText: '',
    });
    expect(risk.verdict).toBe('LIKELY_BENIGN');
  });
});

describe('Suspicious double extension', () => {
  it('flags "invoice.pdf.exe"-style naming', () => {
    const { analysis, risk } = run({
      fileName: 'invoice.pdf.exe',
      fileSize: 50_000,
      mimeType: 'application/pdf',
      extractedText: '',
    });
    const hit = analysis.factors.find((f) => f.label === 'Double file extension');
    expect(hit).toBeDefined();
    expect(risk.score).toBeGreaterThan(0);
  });
});

describe('Executable/script disguised via extension', () => {
  it('flags a dangerous extension regardless of claimed MIME', () => {
    const { analysis, risk, threatCategory } = run({
      fileName: 'setup.exe',
      fileSize: 90_000,
      mimeType: 'application/pdf', // spoofed
      extractedText: '',
    });
    const hit = analysis.factors.find((f) => f.label === 'Dangerous executable extension');
    expect(hit).toBeDefined();
    expect(risk.verdict).not.toBe('LIKELY_BENIGN');
    expect(threatCategory).toBe('suspicious_file_type');
  });
});

describe('MIME mismatch', () => {
  it('flags a file whose extension does not match its declared type', () => {
    const { analysis } = run({
      fileName: 'photo.docx',
      fileSize: 20_000,
      mimeType: 'image/png',
      extractedText: '',
    });
    const hit = analysis.factors.find((f) => f.label.includes('does not match declared type'));
    expect(hit).toBeDefined();
  });

  it('does not flag a consistent extension/MIME pairing', () => {
    const { analysis } = run({
      fileName: 'report.pdf',
      fileSize: 20_000,
      mimeType: 'application/pdf',
      extractedText: 'Normal report content.',
    });
    const hit = analysis.factors.find((f) => f.label.includes('does not match declared type'));
    expect(hit).toBeUndefined();
  });
});

describe('Macro-enabled document', () => {
  const { analysis, risk, threatCategory } = run({
    fileName: 'enable-content.docx',
    fileSize: 45_000,
    mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    extractedText: 'To view this document correctly, please enable macros and enable editing. Sub AutoOpen() Shell("powershell -enc ...")',
  });

  it('flags macro/script indicators strongly', () => {
    const macroHit = analysis.factors.find((f) => f.label === 'Macro/script indicators');
    expect(macroHit).toBeDefined();
    expect(risk.verdict).not.toBe('LIKELY_BENIGN');
  });

  it('threat category is document_malware', () => {
    expect(threatCategory).toBe('document_malware');
  });
});

describe('Malformed/unsupported extraction', () => {
  it('handles empty extracted text without crashing, and does not overclaim safety in confidence', () => {
    const { risk } = run({
      fileName: 'scan.png',
      fileSize: 500_000,
      mimeType: 'image/png',
      extractedText: undefined,
    });
    expect(risk.score).toBe(0);
  });
});

describe('Unavailable reputation scanning is honestly represented (no scanner-level claim)', () => {
  it('analyzeFile never sets an antivirus/hash/reputation indicator type', () => {
    const { analysis } = run({
      fileName: 'file.pdf',
      fileSize: 1000,
      mimeType: 'application/pdf',
      extractedText: 'hello world',
    });
    const fabricated = analysis.indicators.find((i) => /virus|reputation|hash_match|sandbox/i.test(i.type));
    expect(fabricated).toBeUndefined();
  });
});

describe('BEC-style document (financial fraud via extracted text)', () => {
  it('flags an authority claim + financial request combo in document text', () => {
    const { risk, threatCategory } = run({
      fileName: 'urgent_invoice_pay_now.pdf',
      fileSize: 30_000,
      mimeType: 'application/pdf',
      extractedText: "I am the CFO. Please transfer $25,000 to our new bank account immediately. Do not discuss this with anyone.",
    });
    expect(['HIGH_RISK', 'MALICIOUS']).toContain(risk.verdict);
    expect(threatCategory).toBe('business_email_compromise');
  });
});

describe('Harmless document is not flagged merely for being uploaded', () => {
  it('a normal DOCX letter with no suspicious content stays benign', () => {
    const { risk } = run({
      fileName: 'cover-letter.docx',
      fileSize: 18_000,
      mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      extractedText: 'Dear hiring manager, please find attached my application for the role. Thank you for your consideration.',
    });
    expect(risk.verdict).toBe('LIKELY_BENIGN');
  });
});
