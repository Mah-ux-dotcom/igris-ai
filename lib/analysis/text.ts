import { RiskFactor } from '../risk-engine';
import { extractUrls, detectUrgency, detectAiGeneratedText } from './utils';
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
  detectOtpRelayRequest,
  detectOtpMention,
  detectPrizeClaim,
  detectFeeRequest,
  detectSensitiveInfoTokens,
  detectInfoRequestFraming,
  detectCoercion,
} from './text-intelligence';

export type IndicatorSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export interface TextIndicator {
  type: string;
  value: string;
  severity: IndicatorSeverity;
}

export interface TextAnalysis {
  factors: RiskFactor[];
  indicators: TextIndicator[];
  extractedUrls: string[];
  urgencyPhrases: string[];
  credentialSignals: { strong: string[]; weak: string[]; negated: string[] };
  financialSignals: { strong: string[]; weak: string[]; destinationChange: string[] };
  otpRelayPhrases: string[];
  prizeSignals: { claim: string[]; feeRequest: string[] };
  sensitiveInfoRequest: { tokens: string[]; framing: string[] };
  impersonation: { authorityClaims: string[]; actionRequests: string[]; secrecySignals: string[]; isBEC: boolean };
  accountThreatPhrases: string[];
  aiSignals: string[];
  evidenceQuality: { strongSignalCount: number; weakSignalCount: number };
}

function severityForWeight(weight: number): IndicatorSeverity {
  if (weight >= 25) return 'critical';
  if (weight >= 15) return 'high';
  if (weight >= 8) return 'medium';
  return 'low';
}

export function analyzeText(text: string, channel?: string): TextAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: TextIndicator[] = [];

  const urls = extractUrls(text);
  const urgencyPhrasesAll = detectUrgency(text);
  const aiSignals = detectAiGeneratedText(text);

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
  const otpRelay = detectOtpRelayRequest(text);
  const otpMention = detectOtpMention(text);
  const prizeClaim = detectPrizeClaim(text);
  const feeRequest = detectFeeRequest(text);
  const sensitiveTokens = detectSensitiveInfoTokens(text);
  const infoFraming = detectInfoRequestFraming(text);
  const coercion = detectCoercion(text);

  let urgencyConsumed = false;
  let secrecyConsumed = false;

  // ------------------------------------------------------------------
  // Embedded links — delegate to the Link scanner's own analysis rather
  // than re-implementing URL heuristics here. Only the link's OWN risk
  // score/top signal is folded in (as one factor per suspicious link),
  // not every one of its sub-factors, to avoid double-counting.
  // ------------------------------------------------------------------
  for (const url of urls) {
    const linkAnalysis = analyzeLink(url);
    const linkWeight = linkAnalysis.factors.reduce((s, f) => s + Math.max(0, f.weight), 0);
    if (linkWeight >= 15) {
      const topFactor = [...linkAnalysis.factors].sort((a, b) => b.weight - a.weight)[0];
      const weight = Math.min(25, Math.round(linkWeight * 0.6));
      factors.push({
        label: 'Message contains a suspicious link',
        detail: `The embedded link ("${url}") was independently analyzed and found suspicious — most notably: ${topFactor?.label || 'multiple structural anomalies'}.`,
        weight,
        category: 'url',
      });
      indicators.push({ type: 'suspicious_embedded_link', value: url, severity: severityForWeight(weight) });
    }
  }

  if (channel === 'sms') {
    for (const url of urls) {
      if (url.length < 25) {
        factors.push({
          label: 'Short URL in SMS',
          detail: 'Short URLs in text messages are a hallmark of SMS phishing (smishing) — weak signal on its own.',
          weight: 5,
          category: 'structural',
        });
        break;
      }
    }
  }

  // ------------------------------------------------------------------
  // Credential phishing (contextual, same tiering as Email)
  // ------------------------------------------------------------------
  if (credNegation.length > 0 && credStrong.length === 0) {
    indicators.push({ type: 'credential_negation', value: credNegation.slice(0, 2).join(', '), severity: 'info' });
  } else if (credStrong.length > 0) {
    let weight = 20;
    const reinforcing: string[] = [];
    if (urgencyPhrasesAll.length > 0) { weight += 5; urgencyConsumed = true; reinforcing.push('urgency language'); }
    if (accountThreat.length > 0) { weight += 6; reinforcing.push('account-threat language'); }
    factors.push({
      label: 'Credential-harvesting request',
      detail: `Message directly requests credentials: ${credStrong.slice(0, 3).join(', ')}.${reinforcing.length ? ` Reinforced by: ${reinforcing.join(', ')}.` : ''}`,
      weight,
      category: 'credential',
    });
    indicators.push({ type: 'credential_request', value: credStrong.slice(0, 3).join(', '), severity: severityForWeight(weight) });
  } else if (credWeak.length > 0) {
    factors.push({
      label: 'Password/credential terminology present',
      detail: `Phrases: ${credWeak.slice(0, 3).join(', ')}. Present without a clear credential request — weak, informational signal only.`,
      weight: 3,
      category: 'credential',
    });
  }

  // ------------------------------------------------------------------
  // OTP/MFA relay request — asking someone to relay a code back is
  // reliably a social-engineering red flag, unlike a bare mention.
  // ------------------------------------------------------------------
  if (otpRelay.length > 0) {
    let weight = 22;
    const reinforcing: string[] = [];
    if (accountThreat.length > 0) { weight += 6; reinforcing.push('account-threat language'); }
    if (urgencyPhrasesAll.length > 0 && !urgencyConsumed) { weight += 5; urgencyConsumed = true; reinforcing.push('urgency language'); }
    factors.push({
      label: 'Request to relay a verification code',
      detail: `Message asks the recipient to read back or share a one-time/verification code ("${otpRelay[0]}"). Legitimate services never ask you to relay a code back to them — this is a well-known account-takeover technique.${reinforcing.length ? ` Reinforced by: ${reinforcing.join(', ')}.` : ''}`,
      weight,
      category: 'credential',
    });
    indicators.push({ type: 'otp_relay_request', value: otpRelay[0], severity: severityForWeight(weight) });
  } else if (otpMention.length > 0) {
    indicators.push({ type: 'otp_mention', value: otpMention[0], severity: 'info' });
  }

  // ------------------------------------------------------------------
  // Account-threat language — distinct signal, always its own factor
  // ------------------------------------------------------------------
  if (accountThreat.length > 0) {
    factors.push({
      label: 'Account-threat language',
      detail: `Phrases: ${accountThreat.slice(0, 2).join(', ')}. Threatening account suspension/closure is a common pressure tactic.`,
      weight: 8,
      category: 'social_engineering',
    });
    indicators.push({ type: 'account_threat', value: accountThreat.slice(0, 2).join(', '), severity: 'medium' });
  }

  // ------------------------------------------------------------------
  // Executive/authority impersonation + financial request (BEC-style)
  // ------------------------------------------------------------------
  const isBEC = authorityClaims.length > 0 && actionRequests.length > 0 && (finStrong.length > 0 || finDestChange.length > 0);
  if (isBEC) {
    const reinforcing: string[] = [];
    let dimensionCount = 0;
    if (secrecySignals.length > 0) { dimensionCount++; secrecyConsumed = true; reinforcing.push('secrecy/bypass-verification language'); }
    if (urgencyPhrasesAll.length > 0 && !urgencyConsumed) { dimensionCount++; urgencyConsumed = true; reinforcing.push('urgency language'); }
    if (finDestChange.length > 0) { dimensionCount++; reinforcing.push('a changed/new payment destination'); }
    const largeAmount = detectLargeMonetaryAmount(text);
    if (largeAmount) { dimensionCount++; reinforcing.push(`a specific high-value amount (${largeAmount})`); }
    const weight = 28 + reinforcementBonus(dimensionCount);
    factors.push({
      label: 'Authority claim combined with a financial request',
      detail: `Message claims authority ("${authorityClaims[0]}") and directly requests financial action ("${actionRequests[0]}"). Reinforced by: ${reinforcing.join(', ') || 'none'}. This combination is consistent with a Business Email Compromise-style scam.`,
      weight,
      category: 'impersonation',
    });
    indicators.push({ type: 'authority_financial_combo', value: authorityClaims[0], severity: severityForWeight(weight) });
  } else if (finStrong.length > 0 || finDestChange.length > 0) {
    let weight = 18;
    const reinforcing: string[] = [];
    if (finDestChange.length > 0) { weight += 8; reinforcing.push('a changed/new payment destination'); }
    if (secrecySignals.length > 0 && !secrecyConsumed) { weight += 8; secrecyConsumed = true; reinforcing.push('secrecy language'); }
    if (urgencyPhrasesAll.length > 0 && !urgencyConsumed) { weight += 5; urgencyConsumed = true; reinforcing.push('urgency language'); }
    factors.push({
      label: 'Financial scam request',
      detail: `Phrases: ${[...finDestChange, ...finStrong].slice(0, 3).join(', ')}.${reinforcing.length ? ` Reinforced by: ${reinforcing.join(', ')}.` : ''}`,
      weight,
      category: 'financial',
    });
    indicators.push({ type: 'financial_request', value: [...finDestChange, ...finStrong].slice(0, 3).join(', '), severity: severityForWeight(weight) });
  } else if (finWeak.length > 0) {
    factors.push({
      label: 'Financial terminology present',
      detail: `Phrases: ${finWeak.slice(0, 3).join(', ')}. Ordinary correspondence often mentions payments — weak, informational signal only.`,
      weight: 3,
      category: 'financial',
    });
  }

  // ------------------------------------------------------------------
  // Prize / reward scam — claim alone is weak; claim + fee request is the
  // classic advance-fee-fraud pattern.
  // ------------------------------------------------------------------
  if (prizeClaim.length > 0 && feeRequest.length > 0) {
    factors.push({
      label: 'Prize claim combined with an upfront fee request',
      detail: `Message claims a prize/reward ("${prizeClaim[0]}") and asks for payment to release it ("${feeRequest[0]}") — a classic advance-fee scam pattern. Legitimate prizes never require payment to be claimed.`,
      weight: 24,
      category: 'financial',
    });
    indicators.push({ type: 'prize_fee_scam', value: `${prizeClaim[0]} + ${feeRequest[0]}`, severity: 'high' });
  } else if (prizeClaim.length > 0) {
    factors.push({
      label: 'Prize/reward claim language',
      detail: `Phrases: ${prizeClaim.slice(0, 2).join(', ')}. Present without an accompanying fee/payment request — weak signal on its own.`,
      weight: 4,
      category: 'social_engineering',
    });
  }

  // ------------------------------------------------------------------
  // Sensitive-information request — token alone is weak; a token paired
  // with a direct request framing is meaningful.
  // ------------------------------------------------------------------
  if (sensitiveTokens.length > 0 && infoFraming.length > 0) {
    factors.push({
      label: 'Direct request for sensitive personal information',
      detail: `Message asks for sensitive information (${sensitiveTokens.slice(0, 2).join(', ')}) using direct request framing ("${infoFraming[0]}").`,
      weight: 18,
      category: 'credential',
    });
    indicators.push({ type: 'sensitive_info_request', value: sensitiveTokens.slice(0, 2).join(', '), severity: 'high' });
  } else if (sensitiveTokens.length > 0) {
    factors.push({
      label: 'Mentions sensitive-information terminology',
      detail: `Terms: ${sensitiveTokens.slice(0, 2).join(', ')}. Present without a clear request directed at the recipient — weak, informational signal only.`,
      weight: 3,
      category: 'credential',
    });
  }

  // ------------------------------------------------------------------
  // Urgency / secrecy / coercion — only standalone if not already spent
  // as a bonus on a composite above (avoids double-counting).
  // ------------------------------------------------------------------
  if (urgencyPhrasesAll.length > 0 && !urgencyConsumed) {
    factors.push({
      label: 'Urgency language present',
      detail: `Phrases: ${urgencyPhrasesAll.slice(0, 3).join(', ')}. Urgency alone is a weak signal — it only becomes meaningful when paired with a suspicious request, which was not found here.`,
      weight: urgencyPhrasesAll.length >= 2 ? 4 : 2,
      category: 'behavioral',
    });
  }

  if (secrecySignals.length > 0 && !secrecyConsumed) {
    factors.push({
      label: 'Secrecy / bypass-verification language present',
      detail: `Phrases: ${secrecySignals.slice(0, 2).join(', ')}. Present without an accompanying financial or authority-claim request — weak signal on its own.`,
      weight: 4,
      category: 'behavioral',
    });
  }

  if (coercion.length > 0) {
    factors.push({
      label: 'Coercive language',
      detail: `Phrases: ${coercion.slice(0, 2).join(', ')}.`,
      weight: 5,
      category: 'behavioral',
    });
    indicators.push({ type: 'coercion', value: coercion.slice(0, 2).join(', '), severity: 'low' });
  }

  if (aiSignals.length >= 2) {
    factors.push({
      label: 'AI-generated content indicators',
      detail: `${aiSignals.join('; ')}. Formulaic language may indicate AI-assisted drafting (supporting signal only).`,
      weight: 5,
      category: 'behavioral',
    });
  }

  const strongSignalCount = factors.filter((f) => f.weight >= 15).length;
  const weakSignalCount = factors.filter((f) => f.weight > 0 && f.weight < 15).length;

  return {
    factors,
    indicators,
    extractedUrls: urls,
    urgencyPhrases: urgencyPhrasesAll,
    credentialSignals: { strong: credStrong, weak: credWeak, negated: credNegation },
    financialSignals: { strong: finStrong, weak: finWeak, destinationChange: finDestChange },
    otpRelayPhrases: otpRelay,
    prizeSignals: { claim: prizeClaim, feeRequest },
    sensitiveInfoRequest: { tokens: sensitiveTokens, framing: infoFraming },
    impersonation: { authorityClaims, actionRequests, secrecySignals, isBEC },
    accountThreatPhrases: accountThreat,
    aiSignals,
    evidenceQuality: { strongSignalCount, weakSignalCount },
  };
}

export function deriveTextThreatCategory(analysis: TextAnalysis): string {
  if (analysis.factors.length === 0) return 'benign';
  if (analysis.impersonation.isBEC) return 'business_email_compromise';
  if (analysis.otpRelayPhrases.length > 0) return 'account_takeover';
  if (analysis.prizeSignals.claim.length > 0 && analysis.prizeSignals.feeRequest.length > 0) return 'prize_scam';

  const weightByCategory = (cat: string) =>
    analysis.factors.filter((f) => f.category === cat).reduce((s, f) => s + f.weight, 0);

  const credentialWeight = weightByCategory('credential');
  const financialWeight = weightByCategory('financial');
  const impersonationWeight = weightByCategory('impersonation');

  const strongest = Math.max(credentialWeight, financialWeight, impersonationWeight);
  if (strongest === 0) return 'suspicious';
  if (strongest === credentialWeight && credentialWeight >= 15) return 'credential_phishing';
  if (strongest === financialWeight && financialWeight >= 15) return 'financial_scam';
  if (strongest === impersonationWeight && impersonationWeight >= 10) return 'impersonation';
  return 'social_engineering';
}
