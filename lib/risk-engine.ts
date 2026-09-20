import { EvidenceItem, RecommendedAction, RiskBand, Verdict, bandFromScore, verdictFromScore, verdictLabel } from './types';

export interface RiskFactor {
  label: string;
  detail: string;
  weight: number;
  category: string;
}

export interface RiskResult {
  score: number;
  band: RiskBand;
  verdict: Verdict;
  verdictLabel: string;
  factors: RiskFactor[];
}

export function computeRisk(factors: RiskFactor[], scanType?: string): RiskResult {
  const positiveFactors = factors.filter((f) => f.weight > 0);
  const raw = positiveFactors.reduce((sum, f) => sum + Math.max(0, f.weight), 0);
  const score = Math.min(100, Math.round(raw));
  const band = bandFromScore(score);
  const verdict = verdictFromScore(score, positiveFactors.length);
  return { score, band, verdict, verdictLabel: verdictLabel(verdict), factors };
}

export function factorsToEvidence(factors: RiskFactor[]): EvidenceItem[] {
  return factors
    .filter((f) => f.weight > 0)
    .map((f) => ({
      label: f.label,
      detail: f.detail,
      weight: f.weight,
      category: f.category,
    }));
}

// Optional evidence-quality signal. When provided (currently only by the
// Email scanner), confidence is driven by the SPECIFICITY of the evidence
// (how many factors are strong/contextual vs. weak/informational) and by
// whether the LLM validation layer agreed — not merely by how many factors
// exist. This is additive and opt-in: omitting it preserves the exact
// legacy count-based formula below for every other scanner.
export interface ConfidenceQuality {
  strongSignalCount: number;
  weakSignalCount: number;
  llmAgreement?: 'agree' | 'disagree' | 'uncertain';
}

// Evidence-based confidence: reflects how much evidence supports the conclusion,
// NOT how severe the threat is. More evidence = higher confidence in the assessment.
export function computeConfidence(
  evidenceCount: number,
  scanType: string,
  hasLLM: boolean,
  externalIntelAvailable: boolean,
  quality?: ConfidenceQuality,
): number {
  if (quality) {
    let conf = 0.2;
    conf += Math.min(0.3, quality.strongSignalCount * 0.12);
    conf += Math.min(0.1, quality.weakSignalCount * 0.02);
    if (hasLLM) {
      if (quality.llmAgreement === 'agree') conf += 0.15;
      else if (quality.llmAgreement === 'uncertain') conf += 0.03;
      else if (quality.llmAgreement === 'disagree') conf -= 0.1;
      else conf += 0.05;
    }
    if (externalIntelAvailable) conf += 0.1;
    return Math.max(0.15, Math.min(0.95, conf));
  }

  // Base confidence from evidence quantity
  let conf = 0.3;
  conf += Math.min(0.35, evidenceCount * 0.07);
  if (hasLLM) conf += 0.15;
  if (externalIntelAvailable) conf += 0.1;

  // Audio is inherently less confident without a model
  if (scanType === 'audio' && !externalIntelAvailable) {
    conf = Math.min(conf, 0.45);
  }

  // File extraction may miss content
  if (scanType === 'file') {
    conf = Math.min(conf, 0.8);
  }

  return Math.min(0.95, conf);
}

// Contextual actions based on scan type and threat category
export function actionsForRisk(
  verdict: Verdict,
  scanType: string,
  threatCategory: string,
): RecommendedAction[] {
  const actions: RecommendedAction[] = [];

  // LIKELY_BENIGN — minimal actions
  if (verdict === 'LIKELY_BENIGN') {
    actions.push({
      action: 'No immediate action required',
      type: 'recommendation',
      detail: 'No significant indicators detected in the analyzed artifact. This does not guarantee safety — always exercise caution with unexpected communications.',
    });
    return actions;
  }

  // Credential-related threats
  if (threatCategory.includes('credential')) {
    actions.push({
      action: 'Reset credentials if exposed',
      type: 'recommendation',
      detail: 'If any credentials were entered on the suspicious page, reset the affected account passwords immediately and enable multi-factor authentication.',
    });
    actions.push({
      action: 'Revoke active sessions',
      type: 'recommendation',
      detail: 'Review active sessions on the affected account and revoke any unauthorized access.',
    });
  }

  // Financial fraud (includes Business Email Compromise, which is inherently
  // a financial-fraud attempt even though its category string leads with
  // "compromise" rather than "financial"/"fraud")
  if (threatCategory.includes('financial') || threatCategory.includes('fraud') || threatCategory.includes('invoice') || threatCategory.includes('compromise')) {
    actions.push({
      action: 'Verify payment instructions independently',
      type: 'recommendation',
      detail: 'Contact the alleged sender through a known, trusted channel to confirm any payment or fund-transfer request before acting. Do not use contact details from the suspicious message.',
    });
    actions.push({
      action: 'Hold pending transactions',
      type: 'recommendation',
      detail: 'If a transaction was initiated based on the suspicious request, contact your financial institution to hold or reverse it.',
    });
  }

  // Impersonation (BEC is a form of impersonation too — see note above)
  if (threatCategory.includes('impersonation') || threatCategory.includes('compromise')) {
    actions.push({
      action: 'Verify sender identity independently',
      type: 'recommendation',
      detail: 'Contact the alleged sender through a separate, known communication channel to verify the request.',
    });
  }

  // Brand phishing
  if (threatCategory.includes('brand_phishing')) {
    actions.push({
      action: 'Avoid entering information on the site',
      type: 'recommendation',
      detail: 'Do not enter credentials, personal information, or payment details on the suspicious page.',
    });
  }

  // Account takeover / OTP relay requests
  if (threatCategory.includes('account_takeover')) {
    actions.push({
      action: 'Never share a verification code',
      type: 'recommendation',
      detail: 'Do not read back, forward, or share any one-time or verification code with anyone who contacts you. Legitimate providers never ask for this. Contact the provider directly using a known number or app.',
    });
  }

  // Prize / lottery / advance-fee scams
  if (threatCategory.includes('prize') || threatCategory.includes('lottery')) {
    actions.push({
      action: 'Do not pay any fee to claim a prize',
      type: 'recommendation',
      detail: 'Legitimate prizes and rewards never require an upfront payment to release them. Do not send money, gift cards, or personal/financial details to claim this.',
    });
  }

  // Document malware / macros
  if (threatCategory.includes('document_malware') || threatCategory.includes('macro')) {
    actions.push({
      action: 'Do not enable macros or editing',
      type: 'recommendation',
      detail: 'If prompted to "enable macros," "enable editing," or "enable content," do not do so. This is a common technique to execute malicious code from a document.',
    });
  }

  // Audio-specific
  if (scanType === 'audio') {
    actions.push({
      action: 'Verify speaker identity through secondary channel',
      type: 'recommendation',
      detail: 'If the voice message requested an action, verify the speaker\'s identity through a video call or in person before complying.',
    });
    actions.push({
      action: 'Compare against trusted recordings',
      type: 'recommendation',
      detail: 'If available, compare the audio against known authentic recordings of the claimed speaker.',
    });
  }

  // Link-specific
  if (scanType === 'link') {
    actions.push({
      action: 'Avoid opening the URL',
      type: 'recommendation',
      detail: 'Do not visit the URL unless you have independently verified its legitimacy through a trusted source.',
    });
    if (verdict === 'HIGH_RISK' || verdict === 'MALICIOUS') {
      actions.push({
        action: 'Block URL/domain (simulated)',
        type: 'simulation',
        detail: 'In a production deployment, Igris would block this URL across web gateways. This is a simulated action — no actual blocking was performed.',
      });
    }
  }

  // Email-specific
  if (scanType === 'email' && (verdict === 'HIGH_RISK' || verdict === 'MALICIOUS')) {
    actions.push({
      action: 'Quarantine and preserve evidence',
      type: 'recommendation',
      detail: 'Preserve the original email for forensic review. Do not delete — store in a secure location or forward to your security team.',
    });
    actions.push({
      action: 'Block sender domain (simulated)',
      type: 'simulation',
      detail: 'In a production deployment, Igris would block the sender domain across mail gateways. This is a simulated action — no actual blocking was performed.',
    });
  }

  // File-specific
  if (scanType === 'file' && (verdict === 'HIGH_RISK' || verdict === 'MALICIOUS')) {
    actions.push({
      action: 'Isolate the file',
      type: 'recommendation',
      detail: 'Do not open or execute the file. Store it in an isolated location for forensic analysis.',
    });
  }

  // Escalation for high/critical
  if (verdict === 'MALICIOUS' || verdict === 'HIGH_RISK') {
    actions.push({
      action: 'Escalate to security team',
      type: 'recommendation',
      detail: 'Forward findings to your security operations team for investigation and organization-wide awareness.',
    });
  }

  // SUSPICIOUS — lower urgency
  if (verdict === 'SUSPICIOUS' && actions.length === 0) {
    actions.push({
      action: 'Exercise caution',
      type: 'recommendation',
      detail: 'The artifact contains some suspicious characteristics. Verify the source through an independent channel before taking any requested action.',
    });
  }

  return actions;
}

export function standardLimitations(scanType: string): string[] {
  const limits = [
    'Analysis is based on available artifacts and deterministic signals — it is not a substitute for professional forensic review.',
  ];

  if (scanType === 'link') {
    limits.push(
      'External threat-intelligence provider not configured — domain reputation, IP reputation, and known-malware data are unavailable. Absence of a reputation hit does NOT mean the URL is safe.',
    );
  }

  if (scanType === 'audio') {
    limits.push(
      'A dedicated deepfake-detection model is not connected — spectral and temporal analysis is heuristic. Definitive forensic audio analysis requires specialized tooling.',
    );
    limits.push(
      'No voiceprint comparison was performed — speaker identity could not be verified.',
    );
  }

  if (scanType === 'file') {
    limits.push(
      'Files are analyzed statically — no sandbox execution is performed. Macro and script content is extracted textually only.',
    );
    limits.push(
      'No antivirus engine or sandbox detonation is connected — malware detection is based on textual indicators only.',
    );
  }

  if (scanType === 'email') {
    limits.push(
      'External sender-reputation and DMARC/SPF/DKIM verification services are not configured.',
    );
  }

  if (scanType === 'text') {
    limits.push(
      'Sender verification is not available for text messages — analysis is based on message content only.',
    );
  }

  return limits;
}
