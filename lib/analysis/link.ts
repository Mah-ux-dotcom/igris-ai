import { RiskFactor } from '../risk-engine';
import {
  parseUrl,
  UrlInfo,
  isSuspiciousTld,
  hasRedirectParam,
  hasEncodedChars,
  hasShortener,
  isPunycode,
} from './utils';
import {
  isPrivateOrLocalHost,
  detectUserinfoDeception,
  computeApex,
  detectTyposquatApex,
  detectDeceptiveBrandSubdomain,
  isCredentialStyledPath,
  hasDoubleEncoding,
  HostnameApex,
} from './link-intelligence';

export type IndicatorSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export interface LinkIndicator {
  type: string;
  value: string;
  severity: IndicatorSeverity;
}

export interface LinkAnalysis {
  factors: RiskFactor[];
  indicators: LinkIndicator[];
  urlInfo: UrlInfo | null;
  hostnameApex: HostnameApex | null;
  threatIntelAvailable: false;
  finalDestinationUnknown: boolean;
  parseFailed: boolean;
  evidenceQuality: { strongSignalCount: number; weakSignalCount: number };
}

function severityForWeight(weight: number): IndicatorSeverity {
  if (weight >= 20) return 'critical';
  if (weight >= 12) return 'high';
  if (weight >= 6) return 'medium';
  return 'low';
}

export function analyzeLink(rawUrl: string): LinkAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: LinkIndicator[] = [];
  const parsed = parseUrl(rawUrl);

  if (!parsed) {
    return {
      factors: [{
        label: 'URL could not be parsed',
        detail: 'The provided text could not be parsed as a URL. This is an analysis limitation, not evidence of maliciousness — no risk score is derived from unparseable input.',
        weight: 0,
        category: 'structural',
      }],
      indicators: [{ type: 'invalid_url', value: rawUrl, severity: 'info' }],
      urlInfo: null,
      hostnameApex: null,
      threatIntelAvailable: false,
      finalDestinationUnknown: true,
      parseFailed: true,
      evidenceQuality: { strongSignalCount: 0, weakSignalCount: 0 },
    };
  }

  const apex = computeApex(parsed.hostname);
  let finalDestinationUnknown = false;

  // ------------------------------------------------------------------
  // Private / local / IP-literal
  // ------------------------------------------------------------------
  if (parsed.isIp) {
    const isPrivate = isPrivateOrLocalHost(parsed.hostname, true);
    if (isPrivate) {
      factors.push({
        label: 'URL points to a private/local address',
        detail: `"${parsed.hostname}" is a private, loopback, or link-local address — not routable on the public internet. This is unusual for a link received from an external source.`,
        weight: 6,
        category: 'structural',
      });
      indicators.push({ type: 'private_ip_url', value: parsed.hostname, severity: 'medium' });
    } else {
      factors.push({
        label: 'Raw IP address URL',
        detail: `URL points to public IP address ${parsed.hostname} instead of a domain name — legitimate services rarely use raw IPs directly.`,
        weight: 12,
        category: 'url',
      });
      indicators.push({ type: 'ip_url', value: parsed.hostname, severity: 'high' });
    }
  } else if (isPrivateOrLocalHost(parsed.hostname, false)) {
    factors.push({
      label: 'URL points to localhost',
      detail: `"${parsed.hostname}" refers to the local machine, not a public destination.`,
      weight: 6,
      category: 'structural',
    });
    indicators.push({ type: 'localhost_url', value: parsed.hostname, severity: 'medium' });
  }

  // ------------------------------------------------------------------
  // Userinfo deception (https://brand.com@evil.example/)
  // ------------------------------------------------------------------
  const userinfo = detectUserinfoDeception(parsed.username);
  if (userinfo.present) {
    if (userinfo.looksLikeDomainOrBrand) {
      factors.push({
        label: 'Userinfo component mimics a domain/brand name',
        detail: `The URL contains an "@" with a userinfo component ("${userinfo.value}") that looks like a domain or brand name. The browser will navigate to the actual hostname after the "@" (${parsed.hostname}), not to "${userinfo.value}" — this is a classic visual-deception technique to mislead a human reader.`,
        weight: 20,
        category: 'url',
      });
      indicators.push({ type: 'userinfo_deception', value: `${userinfo.value}@${parsed.hostname}`, severity: 'critical' });
    } else {
      factors.push({
        label: 'URL contains an unusual userinfo (@) component',
        detail: `The URL contains a userinfo component before the hostname ("${userinfo.value}@"), which can be used to obscure the real destination.`,
        weight: 6,
        category: 'url',
      });
      indicators.push({ type: 'userinfo_present', value: userinfo.value, severity: 'medium' });
    }
  }

  // ------------------------------------------------------------------
  // Brand impersonation: bounded apex typosquat + deceptive subdomain
  // ------------------------------------------------------------------
  const typosquat = detectTyposquatApex(apex.apexLabel);
  if (typosquat) {
    factors.push({
      label: `Domain resembles ${typosquat.brand}`,
      detail: `The registrable domain "${apex.apexDomain}" differs from "${typosquat.brand}" by only ${typosquat.distance} character edit(s) — a common typosquatting pattern. This is a structural resemblance, not a confirmed impersonation without external verification.`,
      weight: 20,
      category: 'brand_impersonation',
    });
    indicators.push({ type: 'typosquat', value: apex.apexDomain, severity: 'high' });
  }

  const deceptiveSub = detectDeceptiveBrandSubdomain(apex);
  if (deceptiveSub) {
    if (deceptiveSub.strong) {
      factors.push({
        label: `"${deceptiveSub.brand}" placed as a subdomain, not the actual domain`,
        detail: `"${deceptiveSub.brand}" appears as a subdomain label (before the real registrable domain "${apex.apexDomain}"), which is a deliberate placement trick to make a human reader believe the destination belongs to ${deceptiveSub.brand}. The actual owning domain is "${apex.apexDomain}".`,
        weight: 22,
        category: 'brand_impersonation',
      });
      indicators.push({ type: 'deceptive_subdomain', value: parsed.hostname, severity: 'critical' });
    } else {
      factors.push({
        label: `"${deceptiveSub.brand}" appears within a subdomain label`,
        detail: `A subdomain label contains "${deceptiveSub.brand}" as a substring, while the actual registrable domain is "${apex.apexDomain}". Weaker signal than an exact brand subdomain, but still worth verifying.`,
        weight: 10,
        category: 'brand_impersonation',
      });
      indicators.push({ type: 'deceptive_subdomain_weak', value: parsed.hostname, severity: 'medium' });
    }
  }

  // ------------------------------------------------------------------
  // Structural / encoding / TLD signals — each contextual, none alone proof
  // ------------------------------------------------------------------
  if (isSuspiciousTld(parsed.tld)) {
    factors.push({
      label: 'Suspicious TLD',
      detail: `TLD ".${parsed.tld}" is frequently associated with abuse. This is weak, contextual evidence on its own — many legitimate sites also use these TLDs.`,
      weight: 8,
      category: 'url',
    });
    indicators.push({ type: 'suspicious_tld', value: `.${parsed.tld}`, severity: 'low' });
  }

  if (isPunycode(parsed.hostname)) {
    factors.push({
      label: 'Punycode (IDN) domain',
      detail: 'Internationalized domain name uses punycode encoding, commonly used for homograph/confusable-character attacks (e.g. a Cyrillic "а" in place of a Latin "a").',
      weight: 14,
      category: 'homograph',
    });
    indicators.push({ type: 'punycode', value: parsed.hostname, severity: 'high' });
  }

  if (apex.subdomainLabels.length > 3) {
    factors.push({
      label: 'Excessive subdomain nesting',
      detail: `URL has ${apex.subdomainLabels.length} subdomain levels: ${apex.subdomainLabels.join('.')}.`,
      weight: 6,
      category: 'structural',
    });
    indicators.push({ type: 'excessive_subdomains', value: parsed.hostname, severity: 'low' });
  }

  if (hasRedirectParam(parsed.url)) {
    factors.push({
      label: 'Open redirect parameter',
      detail: 'URL contains a redirect parameter that can forward users to an arbitrary destination after loading this one.',
      weight: 8,
      category: 'url',
    });
    indicators.push({ type: 'redirect_param', value: parsed.query, severity: 'medium' });
  }

  if (hasDoubleEncoding(parsed.url)) {
    factors.push({
      label: 'Double-encoded URL component',
      detail: 'URL contains double percent-encoding (e.g. "%25XX"), a stronger obfuscation technique than single encoding — it can bypass naive filters that only decode once.',
      weight: 8,
      category: 'url',
    });
  } else if (hasEncodedChars(parsed.url)) {
    factors.push({
      label: 'Heavy URL encoding',
      detail: 'Excessive percent-encoding can hide the true destination path.',
      weight: 5,
      category: 'url',
    });
  }

  if (hasShortener(parsed.url)) {
    factors.push({
      label: 'URL shortener — final destination unknown',
      detail: 'This is a shortened URL. Shortening itself is not evidence of malicious intent, but it means the real destination cannot be verified from the link alone — treat this as reduced certainty, not increased risk.',
      weight: 4,
      category: 'structural',
    });
    indicators.push({ type: 'shortened_url', value: parsed.hostname, severity: 'low' });
    finalDestinationUnknown = true;
  }

  if (parsed.protocol === 'http:') {
    factors.push({
      label: 'Non-encrypted HTTP',
      detail: 'URL uses unencrypted HTTP instead of HTTPS. Contextual signal only — plenty of legitimate (if outdated) sites still use HTTP, and plenty of phishing sites now use valid HTTPS certificates.',
      weight: 3,
      category: 'url',
    });
    indicators.push({ type: 'no_https', value: 'http://', severity: 'low' });
  }

  if (parsed.port && !['80', '443', '8080', '8443'].includes(parsed.port)) {
    factors.push({
      label: 'Non-standard port',
      detail: `URL uses port ${parsed.port}, which is unusual for a standard web destination.`,
      weight: 5,
      category: 'url',
    });
  }

  // ------------------------------------------------------------------
  // Credential-styled path — escalates when combined with other suspicion
  // ------------------------------------------------------------------
  if (isCredentialStyledPath(parsed.path)) {
    const otherSuspicion = !!typosquat || !!deceptiveSub || (userinfo.present && userinfo.looksLikeDomainOrBrand) || parsed.isIp;
    const weight = otherSuspicion ? 20 : 10;
    factors.push({
      label: 'Credential/login-styled URL path',
      detail: `URL path "${parsed.path}" contains terms associated with login or credential-entry pages.${otherSuspicion ? ' Combined with other suspicious structural signals on this URL, this materially increases concern.' : ' On its own, this is only a weak signal — many legitimate sites have login pages.'}`,
      weight,
      category: 'credential',
    });
    indicators.push({ type: 'credential_path', value: parsed.path, severity: severityForWeight(weight) });
  }

  const strongSignalCount = factors.filter((f) => f.weight >= 15).length;
  const weakSignalCount = factors.filter((f) => f.weight > 0 && f.weight < 15).length;

  return {
    factors,
    indicators,
    urlInfo: parsed,
    hostnameApex: apex,
    threatIntelAvailable: false,
    finalDestinationUnknown,
    parseFailed: false,
    evidenceQuality: { strongSignalCount, weakSignalCount },
  };
}

// Threat category strings are chosen to remain compatible with
// lib/risk-engine.ts's actionsForRisk substring checks (which look for
// 'credential', 'brand_phishing', etc.) — an existing behavior contract.
export function deriveLinkThreatCategory(analysis: LinkAnalysis): string {
  if (analysis.parseFailed) return 'unparseable_url';
  if (analysis.factors.length === 0) return 'benign';

  const weightByCategory = (cat: string) =>
    analysis.factors.filter((f) => f.category === cat).reduce((s, f) => s + f.weight, 0);

  const brandWeight = weightByCategory('brand_impersonation');
  const credentialWeight = weightByCategory('credential');
  const homographWeight = weightByCategory('homograph');
  const urlWeight = weightByCategory('url');

  const strongest = Math.max(brandWeight, credentialWeight, homographWeight, urlWeight);

  if (strongest === 0) return 'suspicious_url';
  if (strongest === brandWeight) return 'brand_phishing';
  if (strongest === homographWeight) return 'homograph_attack';
  if (strongest === credentialWeight && credentialWeight >= 10) return 'credential_harvesting';
  return 'suspicious_url';
}
