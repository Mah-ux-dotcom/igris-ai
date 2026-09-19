import { CorrelationFactor, RelationshipLink, ScanRow, RecommendedAction } from './types';

export interface CorrelationInput {
  scans: ScanRow[];
}

export interface CorrelationOutput {
  isCoordinated: boolean;
  confidence: number;
  correlationSummary: string;
  correlatedRiskScore: number;
  factors: CorrelationFactor[];
  relationships: RelationshipLink[];
  recommendedActions: RecommendedAction[];
}

// Deterministic correlation: looks for shared entities across artifacts
export function correlateArtifacts(scans: ScanRow[]): CorrelationOutput {
  if (scans.length < 2) {
    return {
      isCoordinated: false,
      confidence: 0,
      correlationSummary: 'At least two artifacts are required for correlation analysis.',
      correlatedRiskScore: scans[0]?.risk_score || 0,
      factors: [],
      relationships: [],
      recommendedActions: [],
    };
  }

  const factors: CorrelationFactor[] = [];
  const relationships: RelationshipLink[] = [];
  let correlationPoints = 0;

  // Extract all indicators and URLs from each scan
  const scanEntities = scans.map((scan) => {
    const entities: {
      urls: string[];
      domains: string[];
      emails: string[];
      names: string[];
      financialTerms: string[];
      riskScore: number;
      scanType: string;
      id: string;
    } = {
      urls: [],
      domains: [],
      emails: [],
      names: [],
      financialTerms: [],
      riskScore: scan.risk_score,
      scanType: scan.scan_type,
      id: scan.id,
    };

    for (const ind of scan.indicators) {
      if (ind.type.includes('url') || ind.type.includes('domain')) {
        entities.domains.push(ind.value.toLowerCase());
      }
      if (ind.type.includes('financial')) {
        entities.financialTerms.push(ind.value.toLowerCase());
      }
    }

    // Extract from raw input
    const raw = scan.raw_input;
    if (raw) {
      const text = JSON.stringify(raw).toLowerCase();
      const urlMatches = text.match(/https?:\/\/[^\s"'\\]+/g) || [];
      entities.urls = urlMatches.map((u) => u.replace(/["'\\]+$/, ''));
      const emailMatches = text.match(/[\w.+-]+@[\w-]+\.[\w.-]+/g) || [];
      entities.emails = emailMatches.map((e) => e.toLowerCase());

      // Extract person names / executive titles
      const nameMatches = text.match(/\b(?:ceo|cfo|coo|cto|president|director|chairman|executive|manager)\b/gi) || [];
      entities.names = Array.from(new Set(nameMatches.map((n) => n.toLowerCase())));

      // Financial keywords
      if (text.includes('payment') || text.includes('transfer') || text.includes('invoice') || text.includes('wire')) {
        entities.financialTerms.push('payment/transfer');
      }
    }

    return entities;
  });

  // Check for shared domains/URLs
  for (let i = 0; i < scans.length; i++) {
    for (let j = i + 1; j < scans.length; j++) {
      const a = scanEntities[i];
      const b = scanEntities[j];

      // Shared URLs
      const sharedUrls = a.urls.filter((u) => b.urls.some((u2) => u2.includes(u) || u.includes(u2)));
      if (sharedUrls.length > 0) {
        factors.push({
          factor: 'Shared URL between artifacts',
          detail: `Artifacts ${i + 1} (${a.scanType}) and ${j + 1} (${b.scanType}) reference the same URL: ${sharedUrls[0].slice(0, 80)}`,
          weight: 20,
        });
        relationships.push({
          from: a.id,
          to: b.id,
          label: `Shared URL: ${sharedUrls[0].slice(0, 50)}`,
          strength: 'strong',
        });
        correlationPoints += 20;
      }

      // Shared domains
      const sharedDomains = a.domains.filter((d) => b.domains.includes(d));
      if (sharedDomains.length > 0) {
        factors.push({
          factor: 'Shared domain between artifacts',
          detail: `Artifacts reference the same domain: ${sharedDomains[0]}`,
          weight: 16,
        });
        relationships.push({
          from: a.id,
          to: b.id,
          label: `Shared domain: ${sharedDomains[0]}`,
          strength: 'strong',
        });
        correlationPoints += 16;
      }

      // Shared email addresses
      const sharedEmails = a.emails.filter((e) => b.emails.includes(e));
      if (sharedEmails.length > 0) {
        factors.push({
          factor: 'Shared email address',
          detail: `Both artifacts reference: ${sharedEmails[0]}`,
          weight: 14,
        });
        relationships.push({
          from: a.id,
          to: b.id,
          label: `Shared email: ${sharedEmails[0]}`,
          strength: 'strong',
        });
        correlationPoints += 14;
      }

      // Shared impersonated identity
      const sharedNames = a.names.filter((n) => b.names.includes(n));
      if (sharedNames.length > 0) {
        factors.push({
          factor: 'Shared impersonated identity',
          detail: `Both artifacts reference: ${sharedNames[0]} — possible coordinated impersonation.`,
          weight: 18,
        });
        relationships.push({
          from: a.id,
          to: b.id,
          label: `Shared identity: ${sharedNames[0]}`,
          strength: 'moderate',
        });
        correlationPoints += 18;
      }

      // Shared financial context
      if (a.financialTerms.length > 0 && b.financialTerms.length > 0) {
        factors.push({
          factor: 'Shared financial context',
          detail: `Multiple artifacts reference payment/transfer instructions — consistent with coordinated financial fraud.`,
          weight: 15,
        });
        relationships.push({
          from: a.id,
          to: b.id,
          label: 'Shared financial context',
          strength: 'moderate',
        });
        correlationPoints += 15;
      }

      // Complementary attack patterns (email + link, email + audio, etc.)
      const typePair = [a.scanType, b.scanType].sort().join('+');
      const complementaryPairs = ['email+link', 'audio+email', 'audio+text', 'email+file', 'file+link'];
      if (complementaryPairs.includes(typePair)) {
        if (a.riskScore > 30 && b.riskScore > 30) {
          factors.push({
            factor: 'Complementary attack modalities',
            detail: `${a.scanType} and ${b.scanType} artifacts both show elevated risk — combining ${typePair.replace('+', ' and ')} is a known coordinated attack pattern.`,
            weight: 12,
          });
          relationships.push({
            from: a.id,
            to: b.id,
            label: `Complementary: ${typePair}`,
            strength: 'moderate',
          });
          correlationPoints += 12;
        }
      }
    }
  }

  // Multiple high-risk artifacts
  const highRiskCount = scans.filter((s) => s.risk_score >= 50).length;
  if (highRiskCount >= 2) {
    factors.push({
      factor: 'Multiple high-risk artifacts',
      detail: `${highRiskCount} of ${scans.length} artifacts are rated high or critical risk — this cluster warrants investigation as a potential coordinated incident.`,
      weight: 10,
    });
    correlationPoints += 10;
  }

  // Calculate correlated risk
  const maxRisk = Math.max(...scans.map((s) => s.risk_score));
  const correlatedRiskScore = Math.min(100, maxRisk + correlationPoints);

  const isCoordinated = correlationPoints >= 20;
  const confidence = Math.min(0.95, 0.4 + correlationPoints / 100);

  let summary: string;
  if (isCoordinated) {
    summary = `These ${scans.length} artifacts show ${factors.length} correlation signals totaling ${correlationPoints} correlation points. The evidence is consistent with a coordinated social-engineering attack combining multiple modalities. The maximum individual risk score of ${maxRisk} is escalated to ${correlatedRiskScore} based on cross-artifact correlation.`;
  } else if (correlationPoints > 0) {
    summary = `These ${scans.length} artifacts show some overlapping indicators (${correlationPoints} points), but the evidence is insufficient to conclude a coordinated attack. Individual risk scores remain the primary assessment.`;
  } else {
    summary = `These ${scans.length} artifacts do not show significant correlation signals. They appear to be unrelated threats.`;
  }

  const recommendedActions: RecommendedAction[] = [];
  if (isCoordinated) {
    recommendedActions.push({
      action: 'Treat as coordinated incident',
      type: 'recommendation',
      detail: 'Escalate this case as a potential coordinated social-engineering campaign. Notify security leadership and relevant business units.',
    });
    recommendedActions.push({
      action: 'Preserve all artifacts as evidence',
      type: 'recommendation',
      detail: 'Maintain all related artifacts (emails, files, audio, URLs) in a secure evidence store for forensic investigation.',
    });
    recommendedActions.push({
      action: 'Issue organization-wide alert (simulated)',
      type: 'simulation',
      detail: 'In production, Igris would generate a SOC alert and notify all analysts of the coordinated incident. This is a simulated action.',
    });
  } else {
    recommendedActions.push({
      action: 'Continue monitoring',
      type: 'recommendation',
      detail: 'No strong correlation detected. Continue monitoring for additional related artifacts.',
    });
  }

  return {
    isCoordinated,
    confidence,
    correlationSummary: summary,
    correlatedRiskScore,
    factors,
    relationships,
    recommendedActions,
  };
}
