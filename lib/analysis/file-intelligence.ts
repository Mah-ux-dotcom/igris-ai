// File-specific contextual intelligence. Separate from lib/analysis/utils.ts
// and from Email/Link/Text's own modules.

// Extensions that are inherently high-risk to execute, regardless of what
// MIME type a browser/client claims for the upload. The upload route's
// existing allowlist (isAllowedMimeType in lib/analysis/file.ts) already
// rejects most of these outright — this check exists as defense-in-depth
// for the realistic case of a spoofed Content-Type header (e.g. a renamed
// "invoice.pdf.exe" sent with a claimed application/pdf MIME type).
const DANGEROUS_EXTENSIONS = [
  'exe', 'scr', 'bat', 'cmd', 'ps1', 'vbs', 'js', 'jar', 'msi', 'dll',
  'com', 'pif', 'gadget', 'lnk', 'sh', 'jse', 'wsf', 'hta', 'reg', 'vbe',
];

export function getExtension(fileName: string): string {
  const parts = fileName.toLowerCase().split('.');
  return parts.length > 1 ? parts[parts.length - 1] : '';
}

export function isDangerousExtension(fileName: string): boolean {
  return DANGEROUS_EXTENSIONS.includes(getExtension(fileName));
}

// A loose "what extensions are plausible for this claimed MIME type" map —
// bounded and approximate, used only to flag a clear mismatch (e.g. a
// ".docx" file claimed as "image/png"), not to validate file structure.
const MIME_EXTENSION_GROUPS: Record<string, string[]> = {
  'application/pdf': ['pdf'],
  'application/msword': ['doc'],
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': ['docx'],
  'application/vnd.ms-excel': ['xls'],
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': ['xlsx'],
  'text/plain': ['txt'],
  'text/csv': ['csv'],
  'image/png': ['png'],
  'image/jpeg': ['jpg', 'jpeg'],
  'image/gif': ['gif'],
  'image/webp': ['webp'],
};

export interface MimeMismatch {
  mismatched: boolean;
  claimedMime: string;
  actualExtension: string;
}

export function detectMimeExtensionMismatch(fileName: string, mimeType: string): MimeMismatch {
  const ext = getExtension(fileName);
  const expected = MIME_EXTENSION_GROUPS[mimeType];
  const mismatched = !!expected && ext.length > 0 && !expected.includes(ext);
  return { mismatched, claimedMime: mimeType, actualExtension: ext };
}

// Very weak, informational-only signal — a pressuring filename alone proves
// nothing, but is worth surfacing as part of the evidence trail.
const URGENT_FILENAME_TOKENS = ['urgent', 'immediate', 'overdue', 'final_notice', 'action_required', 'invoice_due'];

export function hasUrgentFilename(fileName: string): boolean {
  const lower = fileName.toLowerCase();
  return URGENT_FILENAME_TOKENS.some((t) => lower.includes(t));
}
