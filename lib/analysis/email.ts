import { RiskFactor } from '../risk-engine';
import {
  extractUrls,
  extractEmails,
  detectUrgency,
  detectFinancialRequests,
  detectCredentialRequests,
  detectImpersonation,
  detectAiGeneratedText,
  detectBrandImpersonation,
  isSuspiciousTld,
  parseUrl,
  hasRedirectParam,
  hasAtInUrl,
  hasEncodedChars,
  hasShortener,
  isPunycode,
} from './utils';

export interface EmailInput {
  sender: string;
  recipient?: string;
  replyTo?: string;
  subject: string;
  body: string;
}

export interface EmailAnalysis {
  factors: RiskFactor[];
  indicators: { type: string; value: string; severity: 'info' | 'low' | 'medium' | 'high' | 'critical' }[];
  extractedUrls: string[];
  extractedEmails: string[];
  senderDomain: string;
  replyToMismatch: boolean;
  urgencyPhrases: string[];
  financialPhrases: string[];
  credentialPhrases: string[];
  impersonationPhrases: string[];
  aiSignals: string[];
  brandImpersonation: { brand: string; distance: number } | null;
}

export function analyzeEmail(input: EmailInput): EmailAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: EmailAnalysis['indicators'] = [];

  const senderMatch = input.sender.match(/@([\w.-]+)/);
  const senderDomain = senderMatch ? senderMatch[1].toLowerCase() : '';
  const replyToMatch = input.replyTo?.match(/@([\w.-]+)/);
  const replyToDomain = replyToMatch ? replyToMatch[1].toLowerCase() : '';
  const replyToMismatch = !!input.replyTo && !!senderDomain && replyToDomain !== senderDomain;

  const fullText = `${input.subject} ${input.body}`;
  const urls = extractUrls(fullText);
  const emails = extractEmails(fullText);
  const urgency = detectUrgency(fullText);
  const financial = detectFinancialRequests(fullText);
  const credential = detectCredentialRequests(fullText);
  const impersonation = detectImpersonation(fullText);
  const aiSignals = detectAiGeneratedText(fullText);
  const brandImp = detectBrandImpersonation(senderDomain);

  // Sender domain analysis
  if (brandImp) {
    factors.push({
      label: `Sender domain impersonates ${brandImp.brand}`,
      detail: `Domain "${senderDomain}" appears to be a typosquat of "${brandImp.brand}" (edit distance: ${brandImp.distance}).`,
      weight: 18,
      category: 'domain_impersonation',
    });
    indicators.push({ type: 'domain_impersonation', value: senderDomain, severity: 'high' });
  }

  if (senderDomain && isSuspiciousTld(senderDomain.split('.').pop() || '')) {
    factors.push({
      label: 'Suspicious TLD on sender domain',
      detail: `Sender domain uses TLD ".${senderDomain.split('.').pop()}" which is commonly abused for phishing.`,
      weight: 12,
      category: 'domain_suspicious',
    });
    indicators.push({ type: 'suspicious_tld', value: senderDomain, severity: 'medium' });
  }

  if (senderDomain && isPunycode(senderDomain)) {
    factors.push({
      label: 'Punycode/IDN domain detected',
      detail: 'Sender domain uses internationalized characters (punycode), a common phishing technique.',
      weight: 14,
      category: 'domain_impersonation',
    });
    indicators.push({ type: 'punycode_domain', value: senderDomain, severity: 'high' });
  }

  // Reply-to mismatch
  if (replyToMismatch) {
    factors.push({
      label: 'Reply-to address mismatch',
      detail: `Sender domain is "${senderDomain}" but reply-to is "${replyToDomain}". This is a classic phishing technique.`,
      weight: 16,
      category: 'reply_to_mismatch',
    });
    indicators.push({ type: 'reply_to_mismatch', value: `${senderDomain} → ${replyToDomain}`, severity: 'high' });
  }

  // URL analysis
  for (const rawUrl of urls) {
    const parsed = parseUrl(rawUrl);
    if (!parsed) continue;

    const urlBrand = detectBrandImpersonation(parsed.hostname);
    if (urlBrand) {
      factors.push({
        label: `URL impersonates ${urlBrand.brand}`,
        detail: `Link "${parsed.hostname}" appears to impersonate "${urlBrand.brand}".`,
        weight: 18,
        category: 'url_impersonation',
      });
      indicators.push({ type: 'url_impersonation', value: parsed.hostname, severity: 'high' });
    }

    if (parsed.isIp) {
      factors.push({
        label: 'URL uses raw IP address',
        detail: `Link points to IP address ${parsed.hostname} instead of a domain name.`,
        weight: 12,
        category: 'url_anomaly',
      });
      indicators.push({ type: 'ip_url', value: parsed.hostname, severity: 'medium' });
    }

    if (isSuspiciousTld(parsed.tld)) {
      factors.push({
        label: 'Suspicious TLD in URL',
        detail: `Link uses TLD ".${parsed.tld}" which is frequently abused.`,
        weight: 8,
        category: 'url_anomaly',
      });
    }

    if (hasRedirectParam(rawUrl)) {
      factors.push({
        label: 'URL contains redirect parameter',
        detail: `Link has an open redirect parameter that can bounce to a different destination.`,
        weight: 10,
        category: 'url_redirect',
      });
      indicators.push({ type: 'redirect_param', value: rawUrl, severity: 'medium' });
    }

    if (hasAtInUrl(rawUrl)) {
      factors.push({
        label: 'URL contains @ symbol',
        detail: 'The @ symbol in a URL can obscure the real destination.',
        weight: 8,
        category: 'url_anomaly',
      });
    }

    if (hasEncodedChars(rawUrl)) {
      factors.push({
        label: 'Heavy URL encoding',
        detail: 'Link contains excessive percent-encoding, which can hide the true destination.',
        weight: 6,
        category: 'url_anomaly',
      });
    }

    if (hasShortener(rawUrl)) {
      factors.push({
        label: 'URL shortener detected',
        detail: 'Shortened URLs can hide the real destination.',
        weight: 6,
        category: 'url_shortener',
      });
      indicators.push({ type: 'shortened_url', value: rawUrl, severity: 'low' });
    }
  }

  // Urgency
  if (urgency.length >= 2) {
    factors.push({
      label: 'Multiple urgency indicators',
      detail: `Phrases: ${urgency.slice(0, 4).join(', ')}. Urgency is a common social-engineering tactic.`,
      weight: 12,
      category: 'urgency',
    });
    indicators.push({ type: 'urgency', value: urgency.slice(0, 3).join(', '), severity: 'medium' });
  } else if (urgency.length === 1) {
    factors.push({
      label: 'Urgency language detected',
      detail: `Phrase: "${urgency[0]}"`,
      weight: 6,
      category: 'urgency',
    });
  }

  // Financial requests
  if (financial.length >= 2) {
    factors.push({
      label: 'Urgent financial request',
      detail: `Phrases: ${financial.slice(0, 4).join(', ')}. Multiple financial terms indicate potential fraud.`,
      weight: 15,
      category: 'financial_fraud',
    });
    indicators.push({ type: 'financial_request', value: financial.slice(0, 3).join(', '), severity: 'high' });
  } else if (financial.length === 1) {
    factors.push({
      label: 'Financial reference detected',
      detail: `Phrase: "${financial[0]}"`,
      weight: 6,
      category: 'financial_fraud',
    });
  }

  // Credential requests
  if (credential.length >= 1) {
    factors.push({
      label: 'Credential-harvesting indicators',
      detail: `Phrases: ${credential.slice(0, 3).join(', ')}. Requests for credentials are a strong phishing signal.`,
      weight: 20,
      category: 'credential_theft',
    });
    indicators.push({ type: 'credential_request', value: credential.slice(0, 3).join(', '), severity: 'critical' });
  }

  // Impersonation
  if (impersonation.length >= 1) {
    factors.push({
      label: 'Executive impersonation indicators',
      detail: `Phrases: ${impersonation.slice(0, 3).join(', ')}. Language suggests authority impersonation.`,
      weight: 15,
      category: 'impersonation',
    });
    indicators.push({ type: 'impersonation', value: impersonation.slice(0, 3).join(', '), severity: 'high' });
  }

  // AI-generated indicators
  if (aiSignals.length >= 2) {
    factors.push({
      label: 'AI-generated content indicators',
      detail: `${aiSignals.join('; ')}. Formulaic language may indicate AI-assisted drafting (supporting signal only).`,
      weight: 6,
      category: 'ai_generated',
    });
    indicators.push({ type: 'ai_generated', value: aiSignals.join('; '), severity: 'low' });
  }

  // Mismatched URLs (display text vs actual)
  const displayUrlMatch = input.body.match(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g);
  if (displayUrlMatch) {
    for (const match of displayUrlMatch) {
      const linkMatch = match.match(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/);
      if (linkMatch) {
        const displayText = linkMatch[1].toLowerCase();
        const actualUrl = linkMatch[2].toLowerCase();
        if (displayText.includes('http') && !actualUrl.includes(displayText.replace(/^https?:\/\//, ''))) {
          factors.push({
            label: 'Link text does not match URL',
            detail: `Display text "${displayText}" points to "${actualUrl}".`,
            weight: 10,
            category: 'url_mismatch',
          });
        }
      }
    }
  }

  // Generic greeting
  if (/dear (sir|madam|valued customer|user|account holder)/i.test(input.body)) {
    factors.push({
      label: 'Generic greeting',
      detail: 'Impersonal greeting ("Dear Sir/Madam", "Dear Valued Customer") is common in mass phishing.',
      weight: 5,
      category: 'social_engineering',
    });
  }

  return {
    factors,
    indicators,
    extractedUrls: urls,
    extractedEmails: emails,
    senderDomain,
    replyToMismatch,
    urgencyPhrases: urgency,
    financialPhrases: financial,
    credentialPhrases: credential,
    impersonationPhrases: impersonation,
    aiSignals,
    brandImpersonation: brandImp,
  };
}
