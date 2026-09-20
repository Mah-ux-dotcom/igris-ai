import { RiskFactor } from '../risk-engine';
import { extractUrls } from './utils';
import { analyzeLink } from './link';
import {
  detectAuthorityClaims,
  detectActionRequests,
  detectSecrecySignals,
  detectDestinationChange,
  detectFinancialStrong,
  detectFinancialWeak,
  detectLargeMonetaryAmount,
  detectCredentialNegation,
  detectCredentialStrong,
  detectCredentialWeak,
  detectAccountThreat,
  reinforcementBonus,
} from './shared-intelligence';
import {
  isDangerousExtension,
  detectMimeExtensionMismatch,
  hasUrgentFilename,
} from './file-intelligence';

export type IndicatorSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export interface FileIndicator {
  type: string;
  value: string;
  severity: IndicatorSeverity;
}

export interface FileAnalysis {
  factors: RiskFactor[];
  indicators: FileIndicator[];
  extractedText: string;
  extractedUrls: string[];
  detectedPatterns: string[];
  fileName: string;
  fileSize: number;
  mimeType: string;
  fileType: string;
  impersonation: { isBEC: boolean };
  evidenceQuality: { strongSignalCount: number; weakSignalCount: number };
}

export interface FileInput {
  fileName: string;
  fileSize: number;
  mimeType: string;
  extractedText?: string;
}

const ALLOWED_MIME = [
  'application/pdf',
  'application/msword',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.ms-excel',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'text/plain',
  'text/csv',
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
];

export const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10 MB

export function isAllowedMimeType(mime: string): boolean {
  return ALLOWED_MIME.includes(mime);
}

export function getFileType(mime: string, fileName: string): string {
  if (mime === 'application/pdf') return 'PDF';
  if (mime.includes('word')) return 'Document';
  if (mime.includes('excel') || mime.includes('spreadsheet')) return 'Spreadsheet';
  if (mime.startsWith('image/')) return 'Image';
  if (mime.startsWith('text/')) return 'Text';
  const ext = fileName.split('.').pop()?.toLowerCase() || '';
  if (ext === 'pdf') return 'PDF';
  if (['doc', 'docx'].includes(ext)) return 'Document';
  if (['xls', 'xlsx'].includes(ext)) return 'Spreadsheet';
  if (['txt', 'csv'].includes(ext)) return 'Text';
  if (['png', 'jpg', 'jpeg', 'gif', 'webp'].includes(ext)) return 'Image';
  return 'Unknown';
}

function severityForWeight(weight: number): IndicatorSeverity {
  if (weight >= 22) return 'critical';
  if (weight >= 14) return 'high';
  if (weight >= 8) return 'medium';
  return 'low';
}

export function analyzeFile(input: FileInput): FileAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: FileIndicator[] = [];
  const patterns: string[] = [];
  const text = input.extractedText || '';

  const fileType = getFileType(input.mimeType, input.fileName);

  // ------------------------------------------------------------------
  // Structural: dangerous extension / MIME spoofing / double extension
  // ------------------------------------------------------------------
  if (isDangerousExtension(input.fileName)) {
    factors.push({
      label: 'Dangerous executable extension',
      detail: `Filename "${input.fileName}" has an extension associated with executable/script content, regardless of the MIME type reported by the upload.`,
      weight: 25,
      category: 'structural',
    });
    indicators.push({ type: 'dangerous_extension', value: input.fileName, severity: 'critical' });
  }

  const mimeCheck = detectMimeExtensionMismatch(input.fileName, input.mimeType);
  if (mimeCheck.mismatched) {
    factors.push({
      label: 'File extension does not match declared type',
      detail: `Filename extension ".${mimeCheck.actualExtension}" is inconsistent with the declared type (${mimeCheck.claimedMime}) — a possible file-type spoofing attempt.`,
      weight: 15,
      category: 'structural',
    });
    indicators.push({ type: 'mime_mismatch', value: `${mimeCheck.actualExtension} vs ${mimeCheck.claimedMime}`, severity: 'high' });
  }

  const extMatch = input.fileName.match(/\.[^.]+\.[^.]+$/);
  if (extMatch) {
    factors.push({
      label: 'Double file extension',
      detail: `Filename "${input.fileName}" has multiple extensions — a common deception technique (e.g. "invoice.pdf.exe").`,
      weight: 12,
      category: 'structural',
    });
    indicators.push({ type: 'double_extension', value: input.fileName, severity: 'medium' });
  }

  if (hasUrgentFilename(input.fileName)) {
    factors.push({
      label: 'Pressuring filename',
      detail: `Filename "${input.fileName}" uses urgency-style wording. Weak, informational signal on its own.`,
      weight: 2,
      category: 'behavioral',
    });
  }

  // ------------------------------------------------------------------
  // Embedded URLs — delegate to the Link scanner, same pattern as Text.
  // ------------------------------------------------------------------
  const urls = extractUrls(text);
  for (const url of urls) {
    const linkAnalysis = analyzeLink(url);
    const linkWeight = linkAnalysis.factors.reduce((s, f) => s + Math.max(0, f.weight), 0);
    if (linkWeight >= 15) {
      const topFactor = [...linkAnalysis.factors].sort((a, b) => b.weight - a.weight)[0];
      const weight = Math.min(22, Math.round(linkWeight * 0.6));
      factors.push({
        label: 'Document contains a suspicious link',
        detail: `The embedded link ("${url}") was independently analyzed and found suspicious — most notably: ${topFactor?.label || 'multiple structural anomalies'}.`,
        weight,
        category: 'url',
      });
      indicators.push({ type: 'suspicious_embedded_link', value: url, severity: severityForWeight(weight) });
      patterns.push('Suspicious embedded link detected');
    } else if (linkWeight > 0) {
      indicators.push({ type: 'embedded_url', value: url, severity: 'low' });
    } else {
      indicators.push({ type: 'embedded_url', value: url, severity: 'info' });
    }
  }

  // ------------------------------------------------------------------
  // Contextual credential / financial / impersonation (shared tiering)
  // ------------------------------------------------------------------
  const authorityClaims = detectAuthorityClaims(text);
  const actionRequests = detectActionRequests(text);
  const secrecySignals = detectSecrecySignals(text);
  const credNegation = detectCredentialNegation(text);
  const credStrong = detectCredentialStrong(text);
  const credWeak = detectCredentialWeak(text);
  const finDestChange = detectDestinationChange(text);
  const finStrong = detectFinancialStrong(text);
  const finWeak = detectFinancialWeak(text);
  const accountThreat = detectAccountThreat(text);

  let secrecyConsumed = false;

  if (credNegation.length > 0 && credStrong.length === 0) {
    indicators.push({ type: 'credential_negation', value: credNegation.slice(0, 2).join(', '), severity: 'info' });
  } else if (credStrong.length > 0) {
    const weight = 18 + (accountThreat.length > 0 ? 6 : 0);
    factors.push({
      label: 'Credential-related content in document',
      detail: `Document text directly requests credentials: ${credStrong.slice(0, 3).join(', ')}.`,
      weight,
      category: 'credential',
    });
    indicators.push({ type: 'credential_request', value: credStrong.slice(0, 3).join(', '), severity: severityForWeight(weight) });
  } else if (credWeak.length > 0) {
    factors.push({
      label: 'Password/credential terminology in document',
      detail: `Phrases: ${credWeak.slice(0, 3).join(', ')}. Weak, informational signal only.`,
      weight: 3,
      category: 'credential',
    });
  }

  if (accountThreat.length > 0) {
    factors.push({
      label: 'Account-threat language in document',
      detail: `Phrases: ${accountThreat.slice(0, 2).join(', ')}.`,
      weight: 8,
      category: 'social_engineering',
    });
  }

  const isBEC = authorityClaims.length > 0 && actionRequests.length > 0 && (finStrong.length > 0 || finDestChange.length > 0);
  if (isBEC) {
    const reinforcing: string[] = [];
    let dimensionCount = 0;
    if (secrecySignals.length > 0) { dimensionCount++; secrecyConsumed = true; reinforcing.push('secrecy language'); }
    if (finDestChange.length > 0) { dimensionCount++; reinforcing.push('a changed/new payment destination'); }
    const largeAmount = detectLargeMonetaryAmount(text);
    if (largeAmount) { dimensionCount++; reinforcing.push(`a specific high-value amount (${largeAmount})`); }
    const weight = 26 + reinforcementBonus(dimensionCount);
    factors.push({
      label: 'Authority claim combined with a financial request in document',
      detail: `Document claims authority ("${authorityClaims[0]}") and directly requests financial action ("${actionRequests[0]}"). Reinforced by: ${reinforcing.join(', ') || 'none'}.`,
      weight,
      category: 'impersonation',
    });
    indicators.push({ type: 'authority_financial_combo', value: authorityClaims[0], severity: severityForWeight(weight) });
    patterns.push('Executive authority claim combined with financial request');
  } else if (finStrong.length > 0 || finDestChange.length > 0) {
    let weight = 16;
    const reinforcing: string[] = [];
    if (finDestChange.length > 0) { weight += 8; reinforcing.push('a changed/new payment destination'); }
    if (secrecySignals.length > 0 && !secrecyConsumed) { weight += 6; secrecyConsumed = true; reinforcing.push('secrecy language'); }
    factors.push({
      label: 'Payment/financial instructions in document',
      detail: `Phrases: ${[...finDestChange, ...finStrong].slice(0, 4).join(', ')}.${reinforcing.length ? ` Reinforced by: ${reinforcing.join(', ')}.` : ''}`,
      weight,
      category: 'financial',
    });
    indicators.push({ type: 'financial_content', value: [...finDestChange, ...finStrong].slice(0, 3).join(', '), severity: severityForWeight(weight) });
    patterns.push('Financial/payment instructions found');
  } else if (finWeak.length > 0) {
    factors.push({
      label: 'Financial terminology in document',
      detail: `Phrases: ${finWeak.slice(0, 3).join(', ')}. Weak, informational signal only — ordinary invoices/letters mention payments.`,
      weight: 3,
      category: 'financial',
    });
  }

  // ------------------------------------------------------------------
  // Structural pattern matches: bank-account-like numbers, macros
  // ------------------------------------------------------------------
  const bankPatterns = text.match(/\b[A-Z]{4}\s?\d{4}\s?\d{4}\s?\d{4}\b/g); // SWIFT-like
  const ibanPatterns = text.match(/\b[A-Z]{2}\d{2}[\d\s]{10,30}\b/g); // IBAN-like
  const accountNum = text.match(/\baccount\s*(?:no|number|#)\.?\s*:?\s*\d{6,}/gi);

  if (bankPatterns || ibanPatterns || accountNum) {
    factors.push({
      label: 'Banking details in document',
      detail: 'Document contains SWIFT/IBAN/account-number-shaped patterns — verify these against known-good records before acting on them.',
      weight: 12,
      category: 'financial',
    });
    indicators.push({
      type: 'banking_details',
      value: [bankPatterns?.[0], ibanPatterns?.[0], accountNum?.[0]].filter(Boolean).join(', '),
      severity: 'high',
    });
    patterns.push('Banking/payment details detected');
  }

  if (/sub\s+auto_open|autoexec|shell\s*\(|powershell|cmd\.exe|wscript|vba|macro/i.test(text)) {
    factors.push({
      label: 'Macro/script indicators',
      detail: 'Document text contains references to macros, scripts, or shell commands.',
      weight: 20,
      category: 'macro',
    });
    indicators.push({ type: 'macro_indicator', value: 'Macro/script references', severity: 'critical' });
    patterns.push('Macro or script references detected');
  }

  if (/enable (macros|editing|content)|click .* enable/i.test(text)) {
    factors.push({
      label: 'Macro-enabling instructions',
      detail: 'Document instructs the reader to enable macros or editing — a common malware delivery technique.',
      weight: 15,
      category: 'macro',
    });
    patterns.push('Instructions to enable macros/editing detected');
  }

  const strongSignalCount = factors.filter((f) => f.weight >= 15).length;
  const weakSignalCount = factors.filter((f) => f.weight > 0 && f.weight < 15).length;

  return {
    factors,
    indicators,
    extractedText: text.slice(0, 5000),
    extractedUrls: urls,
    detectedPatterns: patterns,
    fileName: input.fileName,
    fileSize: input.fileSize,
    mimeType: input.mimeType,
    fileType,
    impersonation: { isBEC },
    evidenceQuality: { strongSignalCount, weakSignalCount },
  };
}

export function deriveFileThreatCategory(analysis: FileAnalysis): string {
  if (analysis.factors.length === 0) return 'benign';
  if (analysis.impersonation.isBEC) return 'business_email_compromise';

  const weightByCategory = (cat: string) =>
    analysis.factors.filter((f) => f.category === cat).reduce((s, f) => s + f.weight, 0);

  const macroWeight = weightByCategory('macro');
  const structuralWeight = weightByCategory('structural');
  const financialWeight = weightByCategory('financial');
  const credentialWeight = weightByCategory('credential');
  const urlWeight = weightByCategory('url');

  const strongest = Math.max(macroWeight, structuralWeight, financialWeight, credentialWeight, urlWeight);
  if (strongest === 0) return 'suspicious_file';
  if (strongest === macroWeight) return 'document_malware';
  if (strongest === structuralWeight) return 'suspicious_file_type';
  if (strongest === financialWeight && financialWeight >= 10) return 'fake_invoice_fraud';
  if (strongest === credentialWeight && credentialWeight >= 15) return 'credential_phishing';
  if (strongest === urlWeight) return 'phishing_document';
  return 'suspicious_file';
}
