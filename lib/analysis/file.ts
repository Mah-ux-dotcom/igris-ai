import { RiskFactor } from '../risk-engine';
import {
  extractUrls,
  detectUrgency,
  detectFinancialRequests,
  detectCredentialRequests,
  detectImpersonation,
} from './utils';

export interface FileAnalysis {
  factors: RiskFactor[];
  indicators: { type: string; value: string; severity: 'info' | 'low' | 'medium' | 'high' | 'critical' }[];
  extractedText: string;
  extractedUrls: string[];
  detectedPatterns: string[];
  fileName: string;
  fileSize: number;
  mimeType: string;
  fileType: string;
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

export function analyzeFile(input: FileInput): FileAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: FileAnalysis['indicators'] = [];
  const patterns: string[] = [];
  const text = input.extractedText || '';

  const fileType = getFileType(input.mimeType, input.fileName);

  // Extract URLs from text content
  const urls = extractUrls(text);

  for (const url of urls) {
    factors.push({
      label: 'URL found in document',
      detail: `Link: ${url}`,
      weight: 10,
      category: 'embedded_url',
    });
    indicators.push({ type: 'embedded_url', value: url, severity: 'medium' });
  }

  // Urgency
  const urgency = detectUrgency(text);
  if (urgency.length >= 1) {
    factors.push({
      label: 'Urgency language in document',
      detail: `Phrases: ${urgency.slice(0, 3).join(', ')}`,
      weight: 10,
      category: 'urgency',
    });
    patterns.push('Urgency language detected');
  }

  // Financial
  const financial = detectFinancialRequests(text);
  if (financial.length >= 1) {
    factors.push({
      label: 'Payment/financial instructions in document',
      detail: `Phrases: ${financial.slice(0, 4).join(', ')}`,
      weight: 16,
      category: 'financial_fraud',
    });
    indicators.push({ type: 'financial_content', value: financial.slice(0, 3).join(', '), severity: 'high' });
    patterns.push('Financial/payment instructions found');
  }

  // Credential
  const credential = detectCredentialRequests(text);
  if (credential.length >= 1) {
    factors.push({
      label: 'Credential-related content in document',
      detail: `Phrases: ${credential.slice(0, 3).join(', ')}`,
      weight: 12,
      category: 'credential_theft',
    });
  }

  // Impersonation
  const impersonation = detectImpersonation(text);
  if (impersonation.length >= 1) {
    factors.push({
      label: 'Impersonation language in document',
      detail: `Phrases: ${impersonation.slice(0, 3).join(', ')}`,
      weight: 12,
      category: 'impersonation',
    });
    patterns.push('Authority impersonation language detected');
  }

  // Account/bank detail patterns
  const bankPatterns = text.match(/\b[A-Z]{4}\s?\d{4}\s?\d{4}\s?\d{4}\b/g); // SWIFT-like
  const ibanPatterns = text.match(/\b[A-Z]{2}\d{2}[\d\s]{10,30}\b/g); // IBAN-like
  const accountNum = text.match(/\baccount\s*(?:no|number|#)\.?\s*:?\s*\d{6,}/gi);

  if (bankPatterns || ibanPatterns || accountNum) {
    factors.push({
      label: 'Banking details in document',
      detail: 'Document contains SWIFT/IBAN/account number patterns — verify these against known-good records.',
      weight: 14,
      category: 'banking_details',
    });
    indicators.push({
      type: 'banking_details',
      value: [bankPatterns?.[0], ibanPatterns?.[0], accountNum?.[0]].filter(Boolean).join(', '),
      severity: 'high',
    });
    patterns.push('Banking/payment details detected');
  }

  // Macro/script indicators (from text extraction)
  if (/sub\s+auto_open|autoexec|shell\s*\(|powershell|cmd\.exe|wscript|vba|macro/i.test(text)) {
    factors.push({
      label: 'Macro/script indicators',
      detail: 'Document text contains references to macros, scripts, or shell commands.',
      weight: 18,
      category: 'macro_malware',
    });
    indicators.push({ type: 'macro_indicator', value: 'Macro/script references', severity: 'critical' });
    patterns.push('Macro or script references detected');
  }

  // Suspicious instructions
  if (/enable (macros|editing|content)|click .* enable/i.test(text)) {
    factors.push({
      label: 'Macro-enabling instructions',
      detail: 'Document instructs the reader to enable macros or editing — a common malware delivery technique.',
      weight: 15,
      category: 'macro_social_engineering',
    });
    patterns.push('Instructions to enable macros/editing detected');
  }

  // Double extension
  const extMatch = input.fileName.match(/\.[^.]+\.[^.]+$/);
  if (extMatch) {
    factors.push({
      label: 'Double file extension',
      detail: `Filename "${input.fileName}" has multiple extensions — a common deception technique.`,
      weight: 10,
      category: 'filename_anomaly',
    });
    indicators.push({ type: 'double_extension', value: input.fileName, severity: 'medium' });
  }

  // Very large file
  if (input.fileSize > 5 * 1024 * 1024) {
    factors.push({
      label: 'Large file',
      detail: `File is ${(input.fileSize / (1024 * 1024)).toFixed(1)} MB — verify legitimacy before opening.`,
      weight: 3,
      category: 'file_size',
    });
  }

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
  };
}
