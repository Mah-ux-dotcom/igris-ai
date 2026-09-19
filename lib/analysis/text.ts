import { RiskFactor } from '../risk-engine';
import {
  extractUrls,
  detectUrgency,
  detectFinancialRequests,
  detectCredentialRequests,
  detectImpersonation,
  detectAiGeneratedText,
  parseUrl,
  detectBrandImpersonation,
  hasRedirectParam,
  isSuspiciousTld,
} from './utils';

export interface TextAnalysis {
  factors: RiskFactor[];
  indicators: { type: string; value: string; severity: 'info' | 'low' | 'medium' | 'high' | 'critical' }[];
  extractedUrls: string[];
  urgencyPhrases: string[];
  financialPhrases: string[];
  credentialPhrases: string[];
  impersonationPhrases: string[];
  aiSignals: string[];
}

export function analyzeText(text: string, channel?: string): TextAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: TextAnalysis['indicators'] = [];

  const urls = extractUrls(text);
  const urgency = detectUrgency(text);
  const financial = detectFinancialRequests(text);
  const credential = detectCredentialRequests(text);
  const impersonation = detectImpersonation(text);
  const aiSignals = detectAiGeneratedText(text);

  for (const rawUrl of urls) {
    const parsed = parseUrl(rawUrl);
    if (!parsed) continue;

    const brand = detectBrandImpersonation(parsed.hostname);
    if (brand) {
      factors.push({
        label: `Link impersonates ${brand.brand}`,
        detail: `URL "${parsed.hostname}" appears to impersonate "${brand.brand}".`,
        weight: 18,
        category: 'url_impersonation',
      });
      indicators.push({ type: 'url_impersonation', value: parsed.hostname, severity: 'high' });
    }

    if (parsed.isIp) {
      factors.push({
        label: 'Raw IP in link',
        detail: `Link uses IP address ${parsed.hostname} instead of a domain.`,
        weight: 10,
        category: 'url_anomaly',
      });
    }

    if (isSuspiciousTld(parsed.tld)) {
      factors.push({
        label: 'Suspicious TLD in link',
        detail: `TLD ".${parsed.tld}" is frequently abused for scams.`,
        weight: 8,
        category: 'url_anomaly',
      });
    }

    if (hasRedirectParam(rawUrl)) {
      factors.push({
        label: 'Link has redirect parameter',
        detail: 'Open redirect parameter can bounce to a hidden destination.',
        weight: 10,
        category: 'url_redirect',
      });
    }
  }

  if (urgency.length >= 2) {
    factors.push({
      label: 'Multiple urgency signals',
      detail: `Phrases: ${urgency.slice(0, 3).join(', ')}`,
      weight: 12,
      category: 'urgency',
    });
    indicators.push({ type: 'urgency', value: urgency.slice(0, 3).join(', '), severity: 'medium' });
  } else if (urgency.length === 1) {
    factors.push({
      label: 'Urgency language',
      detail: `"${urgency[0]}"`,
      weight: 6,
      category: 'urgency',
    });
  }

  if (financial.length >= 1) {
    factors.push({
      label: 'Financial request detected',
      detail: `Phrases: ${financial.slice(0, 3).join(', ')}`,
      weight: 14,
      category: 'financial_fraud',
    });
    indicators.push({ type: 'financial_request', value: financial.slice(0, 3).join(', '), severity: 'high' });
  }

  if (credential.length >= 1) {
    factors.push({
      label: 'Credential-harvesting indicators',
      detail: `Phrases: ${credential.slice(0, 3).join(', ')}`,
      weight: 20,
      category: 'credential_theft',
    });
    indicators.push({ type: 'credential_request', value: credential.slice(0, 3).join(', '), severity: 'critical' });
  }

  if (impersonation.length >= 1) {
    factors.push({
      label: 'Impersonation language',
      detail: `Phrases: ${impersonation.slice(0, 3).join(', ')}`,
      weight: 15,
      category: 'impersonation',
    });
  }

  if (aiSignals.length >= 2) {
    factors.push({
      label: 'AI-generated content indicators',
      detail: `${aiSignals.join('; ')}`,
      weight: 5,
      category: 'ai_generated',
    });
  }

  // SMS-specific: short URLs are very common in SMS phishing
  if (channel === 'sms') {
    for (const url of urls) {
      if (url.length < 25) {
        factors.push({
          label: 'Short URL in SMS',
          detail: 'Short URLs in text messages are a hallmark of SMS phishing (smishing).',
          weight: 8,
          category: 'smishing',
        });
        break;
      }
    }
  }

  // Coercion patterns
  const coercionPatterns = ['you must', 'you have to', 'required to', 'no choice', 'will be terminated', 'will be locked', 'will be deleted'];
  const coercion = coercionPatterns.filter((p) => text.toLowerCase().includes(p));
  if (coercion.length >= 1) {
    factors.push({
      label: 'Coercive language',
      detail: `Phrases: ${coercion.join(', ')}`,
      weight: 10,
      category: 'coercion',
    });
    indicators.push({ type: 'coercion', value: coercion.join(', '), severity: 'medium' });
  }

  return {
    factors,
    indicators,
    extractedUrls: urls,
    urgencyPhrases: urgency,
    financialPhrases: financial,
    credentialPhrases: credential,
    impersonationPhrases: impersonation,
    aiSignals,
  };
}
