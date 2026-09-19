import { RiskFactor } from '../risk-engine';
import {
  parseUrl,
  detectBrandImpersonation,
  isSuspiciousTld,
  hasRedirectParam,
  hasAtInUrl,
  hasEncodedChars,
  hasShortener,
  isPunycode,
} from './utils';

export interface LinkAnalysis {
  factors: RiskFactor[];
  indicators: { type: string; value: string; severity: 'info' | 'low' | 'medium' | 'high' | 'critical' }[];
  urlInfo: ReturnType<typeof parseUrl>;
  threatIntelAvailable: boolean;
}

export function analyzeLink(rawUrl: string): LinkAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: LinkAnalysis['indicators'] = [];
  const parsed = parseUrl(rawUrl);

  if (!parsed) {
    return {
      factors: [{
        label: 'Invalid URL',
        detail: 'The provided URL could not be parsed.',
        weight: 10,
        category: 'invalid_url',
      }],
      indicators: [{ type: 'invalid_url', value: rawUrl, severity: 'medium' }],
      urlInfo: null,
      threatIntelAvailable: false,
    };
  }

  // Brand impersonation
  const brand = detectBrandImpersonation(parsed.hostname);
  if (brand) {
    factors.push({
      label: `Domain impersonates ${brand.brand}`,
      detail: `"${parsed.hostname}" appears to be a typosquat of "${brand.brand}" (edit distance: ${brand.distance}).`,
      weight: 18,
      category: 'brand_impersonation',
    });
    indicators.push({ type: 'brand_impersonation', value: parsed.hostname, severity: 'high' });
  }

  // IP address
  if (parsed.isIp) {
    factors.push({
      label: 'Raw IP address URL',
      detail: `URL points to IP address ${parsed.hostname} — legitimate services rarely use raw IPs.`,
      weight: 12,
      category: 'ip_url',
    });
    indicators.push({ type: 'ip_url', value: parsed.hostname, severity: 'medium' });
  }

  // Suspicious TLD
  if (isSuspiciousTld(parsed.tld)) {
    factors.push({
      label: 'Suspicious TLD',
      detail: `TLD ".${parsed.tld}" is frequently associated with malicious activity.`,
      weight: 10,
      category: 'suspicious_tld',
    });
    indicators.push({ type: 'suspicious_tld', value: `.${parsed.tld}`, severity: 'medium' });
  }

  // Punycode
  if (isPunycode(parsed.hostname)) {
    factors.push({
      label: 'Punycode (IDN) domain',
      detail: 'Internationalized domain name uses punycode encoding, commonly used for homograph attacks.',
      weight: 14,
      category: 'punycode',
    });
    indicators.push({ type: 'punycode', value: parsed.hostname, severity: 'high' });
  }

  // Excessive subdomains
  if (parsed.subdomains.length > 3) {
    factors.push({
      label: 'Excessive subdomain nesting',
      detail: `URL has ${parsed.subdomains.length} subdomain levels: ${parsed.subdomains.join('.')}`,
      weight: 8,
      category: 'subdomain_nesting',
    });
    indicators.push({ type: 'excessive_subdomains', value: parsed.hostname, severity: 'low' });
  }

  // Redirect parameter
  if (hasRedirectParam(parsed.url)) {
    factors.push({
      label: 'Open redirect parameter',
      detail: 'URL contains a redirect parameter that can forward users to an arbitrary destination.',
      weight: 10,
      category: 'redirect',
    });
    indicators.push({ type: 'redirect_param', value: parsed.query, severity: 'medium' });
  }

  // @ in URL
  if (hasAtInUrl(parsed.url)) {
    factors.push({
      label: '@ symbol in URL',
      detail: 'The @ symbol can obscure the real destination in a URL.',
      weight: 8,
      category: 'url_obfuscation',
    });
  }

  // Heavy encoding
  if (hasEncodedChars(parsed.url)) {
    factors.push({
      label: 'Heavy URL encoding',
      detail: 'Excessive percent-encoding can hide the true destination path.',
      weight: 6,
      category: 'url_obfuscation',
    });
  }

  // URL shortener
  if (hasShortener(parsed.url)) {
    factors.push({
      label: 'URL shortener',
      detail: 'Shortened URLs hide the real destination and are commonly used in phishing.',
      weight: 8,
      category: 'url_shortener',
    });
    indicators.push({ type: 'shortened_url', value: parsed.hostname, severity: 'low' });
  }

  // Non-HTTPS
  if (parsed.protocol === 'http:') {
    factors.push({
      label: 'Non-encrypted HTTP',
      detail: 'URL uses unencrypted HTTP instead of HTTPS. Legitimate services typically use HTTPS.',
      weight: 8,
      category: 'no_https',
    });
    indicators.push({ type: 'no_https', value: 'http://', severity: 'low' });
  }

  // Credential-harvesting path keywords
  const credPaths = ['login', 'signin', 'account', 'verify', 'password', 'secure', 'update', 'confirm', 'wallet', 'auth'];
  const pathLower = parsed.path.toLowerCase();
  if (credPaths.some((p) => pathLower.includes(p))) {
    factors.push({
      label: 'Credential-harvesting path indicators',
      detail: `URL path contains terms associated with login/credential pages: "${parsed.path}".`,
      weight: 12,
      category: 'credential_harvesting',
    });
    indicators.push({ type: 'credential_path', value: parsed.path, severity: 'high' });
  }

  // Suspicious query params
  if (parsed.query.length > 100) {
    factors.push({
      label: 'Long query string',
      detail: `Query string is ${parsed.query.length} characters, which can hide tracking or redirect parameters.`,
      weight: 5,
      category: 'url_anomaly',
    });
  }

  // Non-standard port
  if (parsed.port && !['80', '443', '8080'].includes(parsed.port)) {
    factors.push({
      label: 'Non-standard port',
      detail: `URL uses port ${parsed.port}.`,
      weight: 6,
      category: 'url_anomaly',
    });
  }

  return {
    factors,
    indicators,
    urlInfo: parsed,
    threatIntelAvailable: false,
  };
}
