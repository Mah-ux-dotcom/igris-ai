import { RiskFactor } from '../risk-engine';
import {
  extractUrls,
  extractEmails,
  detectUrgency,
  detectAiGeneratedText,
  detectBrandImpersonation,
  isSuspiciousTld,
  parseUrl,
  hasRedirectParam,
  hasAtInUrl,
  hasEncodedChars,
  hasShortener,
  isPunycode,
  levenshtein,
} from './utils';
import {
  parseSenderField,
  isFreemailDomain,
  detectAuthorityClaims,
  detectSignatureAuthorityClaim,
  detectTitleMentions,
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
  isLoginStyledPath,
} from './email-intelligence';

export interface EmailInput {
  sender: string;
  recipient?: string;
  replyTo?: string;
  subject: string;
  body: string;
  // Optional integration boundary for future SPF/DKIM/DMARC support.
  // Not parsed today — raw headers are not part of the current input
  // contract. Kept optional so passing it never breaks existing callers,
  // and so a future header-analysis pass has somewhere to plug in without
  // changing this interface again.
  headers?: string;
}

export type IndicatorSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export interface EmailIndicator {
  type: string;
  value: string;
  severity: IndicatorSeverity;
}

export interface EmailAnalysis {
  factors: RiskFactor[];
  indicators: EmailIndicator[];
  extractedUrls: string[];
  extractedEmails: string[];
  senderDomain: string;
  senderDisplayName: string | null;
  replyToDomain: string;
  replyToMismatch: boolean;
  replyToLookalike: boolean;
  urgencyPhrases: string[];
  credentialSignals: { strong: string[]; weak: string[]; negated: string[] };
  financialSignals: { strong: string[]; weak: string[]; destinationChange: string[] };
  impersonation: {
    authorityClaims: string[];
    titleMentions: string[];
    actionRequests: string[];
    secrecySignals: string[];
    isBEC: boolean;
  };
  accountThreatPhrases: string[];
  aiSignals: string[];
  brandImpersonation: { brand: string; distance: number } | null;
  headerAnalysisAvailable: boolean;
  evidenceQuality: { strongSignalCount: number; weakSignalCount: number };
}

function severityForWeight(weight: number): IndicatorSeverity {
  if (weight >= 25) return 'critical';
  if (weight >= 15) return 'high';
  if (weight >= 8) return 'medium';
  return 'low';
}

export function analyzeEmail(input: EmailInput): EmailAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: EmailIndicator[] = [];

  const senderFields = parseSenderField(input.sender);
  const senderDomain = senderFields.domain;
  const replyToFields = input.replyTo ? parseSenderField(input.replyTo) : null;
  const replyToDomain = replyToFields?.domain || '';
  const replyToMismatch = !!replyToDomain && !!senderDomain && replyToDomain !== senderDomain;

  const fullText = `${input.subject} ${input.body}`;
  const urls = extractUrls(fullText);
  const emails = extractEmails(fullText);

  const urgencyPhrasesAll = detectUrgency(fullText);
  const aiSignals = detectAiGeneratedText(fullText);
  const brandImp = detectBrandImpersonation(senderDomain);

  const signatureClaim = detectSignatureAuthorityClaim(input.body);
  const authorityClaims = [...detectAuthorityClaims(fullText), ...(signatureClaim ? [signatureClaim] : [])];
  const titleMentions = detectTitleMentions(fullText);
  const actionRequests = detectActionRequests(fullText);
  const secrecySignals = detectSecrecySignals(fullText);

  const credNegation = detectCredentialNegation(fullText);
  const credStrong = detectCredentialStrong(fullText);
  const credWeak = detectCredentialWeak(fullText);

  const finDestChange = detectDestinationChange(fullText);
  const finStrong = detectFinancialStrong(fullText);
  const finWeak = detectFinancialWeak(fullText);

  const accountThreat = detectAccountThreat(fullText);

  // Tracks whether urgency/secrecy have already been "spent" as a bonus on
  // a composite factor, so they don't also get counted a second time as a
  // standalone factor (avoids double-counting the same underlying signal).
  let urgencyConsumed = false;
  let secrecyConsumed = false;

  // ------------------------------------------------------------------
  // Sender / domain analysis
  // ------------------------------------------------------------------
  if (brandImp) {
    factors.push({
      label: `Sender domain impersonates ${brandImp.brand}`,
      detail: `Domain "${senderDomain}" appears to be a typosquat of "${brandImp.brand}" (edit distance: ${brandImp.distance}).`,
      weight: 18,
      category: 'sender',
    });
    indicators.push({ type: 'domain_impersonation', value: senderDomain, severity: 'high' });
  }

  if (senderDomain && isSuspiciousTld(senderDomain.split('.').pop() || '')) {
    factors.push({
      label: 'Suspicious TLD on sender domain',
      detail: `Sender domain uses TLD ".${senderDomain.split('.').pop()}" which is commonly abused for phishing.`,
      weight: 10,
      category: 'sender',
    });
    indicators.push({ type: 'suspicious_tld', value: senderDomain, severity: 'medium' });
  }

  if (senderDomain && isPunycode(senderDomain)) {
    factors.push({
      label: 'Punycode/IDN sender domain',
      detail: 'Sender domain uses internationalized characters (punycode), a common phishing technique.',
      weight: 14,
      category: 'sender',
    });
    indicators.push({ type: 'punycode_domain', value: senderDomain, severity: 'high' });
  }

  let replyToLookalike = false;
  if (replyToMismatch) {
    const distance = levenshtein(senderDomain, replyToDomain);
    replyToLookalike = distance > 0 && distance <= 3 && senderDomain.length >= 4;
    if (replyToLookalike) {
      factors.push({
        label: 'Reply-to domain closely resembles sender domain',
        detail: `Sender domain is "${senderDomain}" but reply-to is "${replyToDomain}" (edit distance ${distance}) — a lookalike reply-to is a classic BEC/phishing technique.`,
        weight: 20,
        category: 'sender',
      });
      indicators.push({ type: 'reply_to_lookalike', value: `${senderDomain} → ${replyToDomain}`, severity: 'high' });
    } else {
      factors.push({
        label: 'Reply-to address mismatch',
        detail: `Sender domain is "${senderDomain}" but reply-to is "${replyToDomain}". This is a signal worth verifying, not proof of malicious intent on its own — some legitimate mail flows use a different reply-to.`,
        weight: 12,
        category: 'sender',
      });
      indicators.push({ type: 'reply_to_mismatch', value: `${senderDomain} → ${replyToDomain}`, severity: 'medium' });
    }
  }

  if (senderDomain && isFreemailDomain(senderDomain) && (authorityClaims.length > 0 || finStrong.length > 0 || finDestChange.length > 0)) {
    factors.push({
      label: 'Free webmail sender combined with authority/financial claim',
      detail: `Sender uses a free consumer email domain ("${senderDomain}") while the message claims organizational authority or makes a financial request — legitimate executives and finance teams do not typically use free webmail for this.`,
      weight: 8,
      category: 'sender',
    });
    indicators.push({ type: 'freemail_sender', value: senderDomain, severity: 'medium' });
  }

  // ------------------------------------------------------------------
  // URL analysis
  // ------------------------------------------------------------------
  let hasLoginUrl = false;
  for (const rawUrl of urls) {
    const parsed = parseUrl(rawUrl);
    if (!parsed) continue;

    const urlBrand = detectBrandImpersonation(parsed.hostname);
    if (urlBrand) {
      factors.push({
        label: `URL impersonates ${urlBrand.brand}`,
        detail: `Link "${parsed.hostname}" appears to impersonate "${urlBrand.brand}".`,
        weight: 18,
        category: 'url',
      });
      indicators.push({ type: 'url_impersonation', value: parsed.hostname, severity: 'high' });
    }

    if (parsed.isIp) {
      factors.push({
        label: 'URL uses raw IP address',
        detail: `Link points to IP address ${parsed.hostname} instead of a domain name.`,
        weight: 12,
        category: 'url',
      });
      indicators.push({ type: 'ip_url', value: parsed.hostname, severity: 'medium' });
    }

    if (isSuspiciousTld(parsed.tld)) {
      factors.push({
        label: 'Suspicious TLD in URL',
        detail: `Link uses TLD ".${parsed.tld}" which is frequently abused.`,
        weight: 8,
        category: 'url',
      });
    }

    if (isPunycode(parsed.hostname)) {
      factors.push({
        label: 'Punycode (IDN) URL',
        detail: `Link hostname "${parsed.hostname}" uses punycode encoding, commonly used for homograph attacks.`,
        weight: 10,
        category: 'url',
      });
      indicators.push({ type: 'punycode_url', value: parsed.hostname, severity: 'high' });
    }

    if (hasRedirectParam(rawUrl)) {
      factors.push({
        label: 'URL contains redirect parameter',
        detail: 'Link has an open redirect parameter that can bounce to a different destination.',
        weight: 10,
        category: 'url',
      });
      indicators.push({ type: 'redirect_param', value: rawUrl, severity: 'medium' });
    }

    if (hasAtInUrl(rawUrl)) {
      factors.push({
        label: 'URL contains @ symbol',
        detail: 'The @ symbol in a URL can obscure the real destination.',
        weight: 8,
        category: 'url',
      });
    }

    if (hasEncodedChars(rawUrl)) {
      factors.push({
        label: 'Heavy URL encoding',
        detail: 'Link contains excessive percent-encoding, which can hide the true destination.',
        weight: 6,
        category: 'url',
      });
    }

    if (hasShortener(rawUrl)) {
      factors.push({
        label: 'URL shortener detected',
        detail: 'Shortened URLs can hide the real destination. Not proof of malicious intent on its own.',
        weight: 6,
        category: 'url',
      });
      indicators.push({ type: 'shortened_url', value: rawUrl, severity: 'low' });
    }

    if (parsed.protocol === 'http:') {
      factors.push({
        label: 'Non-encrypted HTTP link',
        detail: 'Link uses unencrypted HTTP instead of HTTPS. Weak signal on its own.',
        weight: 4,
        category: 'url',
      });
    }

    if (isLoginStyledPath(parsed.path)) {
      hasLoginUrl = true;
      factors.push({
        label: 'Login-styled URL path',
        detail: `URL path "${parsed.path}" contains terms associated with login/credential-entry pages.`,
        weight: 10,
        category: 'credential',
      });
      indicators.push({ type: 'credential_path', value: parsed.path, severity: 'medium' });
    }
  }

  // ------------------------------------------------------------------
  // Credential phishing (contextual)
  // ------------------------------------------------------------------
  if (credNegation.length > 0 && credStrong.length === 0) {
    indicators.push({ type: 'credential_negation', value: credNegation.slice(0, 2).join(', '), severity: 'info' });
  } else if (credStrong.length > 0) {
    let weight = 20;
    const reinforcing: string[] = [];
    if (hasLoginUrl) { weight += 6; reinforcing.push('a login-styled link'); }
    if (urgencyPhrasesAll.length > 0) { weight += 5; urgencyConsumed = true; reinforcing.push('urgency language'); }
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
      detail: `Phrases: ${credWeak.slice(0, 3).join(', ')}. Present in context that does not clearly request credentials — treated as a weak, informational signal only.`,
      weight: 3,
      category: 'credential',
    });
  }

  // ------------------------------------------------------------------
  // Account-threat language (distinct signal, always its own factor)
  // ------------------------------------------------------------------
  if (accountThreat.length > 0) {
    factors.push({
      label: 'Account-threat language',
      detail: `Phrases: ${accountThreat.slice(0, 2).join(', ')}. Threatening account suspension/closure is a common phishing pressure tactic.`,
      weight: 8,
      category: 'social_engineering',
    });
    indicators.push({ type: 'account_threat', value: accountThreat.slice(0, 2).join(', '), severity: 'medium' });
  }

  // ------------------------------------------------------------------
  // Executive impersonation / BEC (contextual combination)
  // ------------------------------------------------------------------
  const isBEC = authorityClaims.length > 0 && actionRequests.length > 0 && (finStrong.length > 0 || finDestChange.length > 0);

  if (isBEC) {
    // Severity scales with the NUMBER of independent, structurally distinct
    // dimensions reinforcing the core claim+request+financial-ask pattern —
    // not with how many keywords happened to match. Each dimension below is
    // a genuinely different fact about the message (who they claim to be,
    // how forcefully they're rushing you, whether they're asking you to hide
    // it, whether the payment destination itself is suspicious, how precise
    // the amount is), so they're counted once each regardless of how many
    // phrases within that dimension matched (urgencyConsumed/secrecyConsumed
    // prevent the same signal from also scoring as a standalone factor).
    // The marginal weight of each additional dimension increases, reflecting
    // that a fully-loaded combination (claim + request + urgency + secrecy +
    // a changed destination + a precise amount) is disproportionately more
    // indicative of real BEC than any single one of those facts alone.
    const reinforcing: string[] = [];
    let dimensionCount = 0;
    if (secrecySignals.length > 0) { dimensionCount++; secrecyConsumed = true; reinforcing.push('secrecy/bypass-verification language'); }
    if (urgencyPhrasesAll.length > 0) { dimensionCount++; urgencyConsumed = true; reinforcing.push('urgency language'); }
    if (finDestChange.length > 0) { dimensionCount++; reinforcing.push('a changed/new payment destination'); }
    const largeAmount = detectLargeMonetaryAmount(fullText);
    if (largeAmount) { dimensionCount++; reinforcing.push(`a specific high-value amount (${largeAmount})`); }
    if (reinforcing.length === 0 && finStrong.length > 0) reinforcing.push('a direct wire/transfer request');

    const BEC_BASE_WEIGHT = 28;
    const REINFORCEMENT_INCREMENTS = [10, 12, 14, 16]; // marginal weight for the 1st..4th reinforcing dimension
    const reinforcementBonus = REINFORCEMENT_INCREMENTS.slice(0, dimensionCount).reduce((s, w) => s + w, 0);
    const weight = BEC_BASE_WEIGHT + reinforcementBonus;

    factors.push({
      label: 'Executive authority claim combined with a financial request',
      detail: `Message claims to be an executive ("${authorityClaims[0]}") and directly requests financial action ("${actionRequests[0]}"). Reinforced by: ${reinforcing.join(', ') || 'none'}. This combination is consistent with Business Email Compromise (BEC) — verify independently before acting.`,
      weight,
      category: 'impersonation',
    });
    indicators.push({ type: 'executive_impersonation_bec', value: authorityClaims[0], severity: severityForWeight(weight) });
  } else {
    // Financial fraud without an accompanying authority claim
    if (finStrong.length > 0 || finDestChange.length > 0) {
      let weight = 18;
      const reinforcing: string[] = [];
      if (finDestChange.length > 0) { weight += 8; reinforcing.push('a changed/new payment destination'); }
      if (secrecySignals.length > 0) { weight += 8; secrecyConsumed = true; reinforcing.push('secrecy language'); }
      if (urgencyPhrasesAll.length > 0) { weight += 5; urgencyConsumed = true; reinforcing.push('urgency language'); }
      factors.push({
        label: 'Financial fraud request',
        detail: `Phrases: ${[...finDestChange, ...finStrong].slice(0, 3).join(', ')}.${reinforcing.length ? ` Reinforced by: ${reinforcing.join(', ')}.` : ''}`,
        weight,
        category: 'financial',
      });
      indicators.push({ type: 'financial_request', value: [...finDestChange, ...finStrong].slice(0, 3).join(', '), severity: severityForWeight(weight) });
    } else if (finWeak.length > 0) {
      factors.push({
        label: 'Financial terminology present',
        detail: `Phrases: ${finWeak.slice(0, 3).join(', ')}. Ordinary business correspondence often mentions payments/invoices — treated as a weak, informational signal only.`,
        weight: 3,
        category: 'financial',
      });
    }

    // Authority claim present but not a full BEC combo
    if (authorityClaims.length > 0) {
      if (actionRequests.length > 0) {
        let weight = 14;
        const reinforcing: string[] = [];
        if (secrecySignals.length > 0) { weight += 8; secrecyConsumed = true; reinforcing.push('secrecy language'); }
        if (urgencyPhrasesAll.length > 0) { weight += 5; urgencyConsumed = true; reinforcing.push('urgency language'); }
        factors.push({
          label: 'Executive authority claim combined with a direct action request',
          detail: `Message claims to be an executive ("${authorityClaims[0]}") and makes a direct request ("${actionRequests[0]}").${reinforcing.length ? ` Reinforced by: ${reinforcing.join(', ')}.` : ''} Verify the sender's identity independently before acting.`,
          weight,
          category: 'impersonation',
        });
        indicators.push({ type: 'executive_impersonation', value: authorityClaims[0], severity: severityForWeight(weight) });
      } else {
        factors.push({
          label: 'Executive authority claim without a clear action request',
          detail: `Message claims to be an executive ("${authorityClaims[0]}") but does not pair it with a specific request. Low-weight signal — verify independently if any request follows.`,
          weight: 4,
          category: 'impersonation',
        });
        indicators.push({ type: 'executive_impersonation_weak', value: authorityClaims[0], severity: 'low' });
      }
    }
  }

  // Bare title mentions with no authority claim: informational only, never a risk factor.
  if (titleMentions.length > 0 && authorityClaims.length === 0) {
    indicators.push({ type: 'executive_mention', value: titleMentions.join(', '), severity: 'info' });
  }

  // ------------------------------------------------------------------
  // Urgency / secrecy — only standalone if not already spent as a bonus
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

  // ------------------------------------------------------------------
  // Behavioral / structural signals
  // ------------------------------------------------------------------
  if (aiSignals.length >= 2) {
    factors.push({
      label: 'AI-generated content indicators',
      detail: `${aiSignals.join('; ')}. Formulaic language may indicate AI-assisted drafting (supporting signal only).`,
      weight: 5,
      category: 'behavioral',
    });
  }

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
            category: 'structural',
          });
        }
      }
    }
  }

  if (/dear (sir|madam|valued customer|user|account holder)/i.test(input.body)) {
    factors.push({
      label: 'Generic greeting',
      detail: 'Impersonal greeting ("Dear Sir/Madam", "Dear Valued Customer") is common in mass phishing. Weak signal on its own.',
      weight: 4,
      category: 'social_engineering',
    });
  }

  return finalizeEmailAnalysis({
    factors,
    indicators,
    extractedUrls: urls,
    extractedEmails: emails,
    senderDomain,
    senderDisplayName: senderFields.displayName,
    replyToDomain,
    replyToMismatch,
    replyToLookalike,
    urgencyPhrases: urgencyPhrasesAll,
    credentialSignals: { strong: credStrong, weak: credWeak, negated: credNegation },
    financialSignals: { strong: finStrong, weak: finWeak, destinationChange: finDestChange },
    impersonation: { authorityClaims, titleMentions, actionRequests, secrecySignals, isBEC },
    accountThreatPhrases: accountThreat,
    aiSignals,
    brandImpersonation: brandImp,
    headerAnalysisAvailable: !!input.headers,
  });
}

function finalizeEmailAnalysis(partial: Omit<EmailAnalysis, 'evidenceQuality'>): EmailAnalysis {
  const strongSignalCount = partial.factors.filter((f) => f.weight >= 15).length;
  const weakSignalCount = partial.factors.filter((f) => f.weight > 0 && f.weight < 15).length;

  return {
    ...partial,
    evidenceQuality: { strongSignalCount, weakSignalCount },
  };
}

// Threat category is derived from whichever contextual composite signal
// actually carries the most weight, not from a phrase-presence priority
// chain — so the category shown always matches the strongest evidence.
export function deriveEmailThreatCategory(analysis: EmailAnalysis): string {
  if (analysis.factors.length === 0) return 'benign';
  if (analysis.impersonation.isBEC) return 'business_email_compromise';

  const weightByCategory = (cat: string) =>
    analysis.factors.filter((f) => f.category === cat).reduce((s, f) => s + f.weight, 0);

  const credentialWeight = weightByCategory('credential');
  const financialWeight = weightByCategory('financial');
  const impersonationWeight = weightByCategory('impersonation');
  const brandWeight = analysis.factors
    .filter((f) => f.label.toLowerCase().includes('impersonates'))
    .reduce((s, f) => s + f.weight, 0);

  const strongest = Math.max(credentialWeight, financialWeight, impersonationWeight, brandWeight);

  if (strongest === 0) return 'suspicious';
  if (strongest === credentialWeight && credentialWeight >= 15) return 'credential_phishing';
  if (strongest === financialWeight && financialWeight >= 15) return 'financial_fraud';
  if (strongest === impersonationWeight && impersonationWeight >= 10) return 'executive_impersonation';
  if (strongest === brandWeight && brandWeight > 0) return 'brand_impersonation';
  return 'suspicious';
}
