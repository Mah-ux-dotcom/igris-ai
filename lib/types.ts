// Igris AI — Core type definitions

export type ScanType = 'email' | 'text' | 'link' | 'audio' | 'file';

export type RiskBand = 'low' | 'moderate' | 'high' | 'critical';

export type Verdict = 'LIKELY_BENIGN' | 'SUSPICIOUS' | 'HIGH_RISK' | 'MALICIOUS' | 'INCONCLUSIVE';

export type CaseStatus = 'open' | 'investigating' | 'contained' | 'resolved';

export type CaseSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface EvidenceItem {
  label: string;
  detail: string;
  weight: number;
  category: string;
}

export interface Indicator {
  type: string;
  value: string;
  severity: 'info' | 'low' | 'medium' | 'high' | 'critical';
}

export interface RecommendedAction {
  action: string;
  type: 'recommendation' | 'simulation';
  detail: string;
}

export interface ScanResult {
  scanType: ScanType;
  verdict: Verdict;
  verdictLabel: string;
  riskScore: number;
  riskBand: RiskBand;
  threatCategory: string;
  confidence: number;
  severity: CaseSeverity;
  evidence: EvidenceItem[];
  indicators: Indicator[];
  explanation: string;
  recommendedActions: RecommendedAction[];
  limitations: string[];
  llmReasoning?: string;
  metadata: Record<string, unknown>;
  analysisStartedAt: string;
  analysisCompletedAt: string;
}

export interface ScanRow {
  id: string;
  scan_type: ScanType;
  input_summary: string | null;
  input_hash: string | null;
  raw_input: Record<string, unknown> | null;
  verdict: string | null;
  risk_score: number;
  risk_band: string | null;
  threat_category: string | null;
  confidence: number;
  severity: string | null;
  evidence: EvidenceItem[];
  indicators: Indicator[];
  explanation: string | null;
  recommended_actions: RecommendedAction[];
  limitations: string[];
  llm_reasoning: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface CaseRow {
  id: string;
  case_number: string;
  title: string;
  description: string | null;
  severity: CaseSeverity;
  status: CaseStatus;
  correlation_summary: string | null;
  correlated_risk_score: number;
  correlation_factors: CorrelationFactor[];
  assigned_analyst: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
}

export interface CorrelationFactor {
  factor: string;
  detail: string;
  weight: number;
}

export interface CaseArtifact {
  id: string;
  case_id: string;
  scan_id: string;
  relationship_note: string | null;
  created_at: string;
  scan?: ScanRow;
}

export interface CaseNote {
  id: string;
  case_id: string;
  note: string;
  author: string;
  created_at: string;
}

export interface TimelineEvent {
  id: string;
  case_id: string | null;
  scan_id: string | null;
  event_type: string;
  title: string;
  description: string | null;
  severity: string | null;
  created_at: string;
}

export interface CorrelationResult {
  isCoordinated: boolean;
  confidence: number;
  correlationSummary: string;
  correlatedRiskScore: number;
  factors: CorrelationFactor[];
  relationships: RelationshipLink[];
  recommendedActions: RecommendedAction[];
}

export interface RelationshipLink {
  from: string;
  to: string;
  label: string;
  strength: 'weak' | 'moderate' | 'strong';
}

export function bandFromScore(score: number): RiskBand {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'moderate';
  return 'low';
}

export function severityFromBand(band: RiskBand): CaseSeverity {
  if (band === 'critical') return 'critical';
  if (band === 'high') return 'high';
  if (band === 'moderate') return 'medium';
  return 'low';
}

// Verdict thresholds are intentionally identical to bandFromScore's
// thresholds (75/50/25) so risk band and verdict can never disagree
// (e.g. "low" risk band paired with a "Suspicious" verdict). If either
// table changes, change both together.
export function verdictFromScore(score: number, evidenceCount: number): Verdict {
  if (evidenceCount === 0 && score === 0) return 'LIKELY_BENIGN';
  if (score >= 75) return 'MALICIOUS';
  if (score >= 50) return 'HIGH_RISK';
  if (score >= 25) return 'SUSPICIOUS';
  return 'LIKELY_BENIGN';
}

export function verdictLabel(verdict: Verdict): string {
  switch (verdict) {
    case 'LIKELY_BENIGN':
      return 'Likely Benign';
    case 'SUSPICIOUS':
      return 'Suspicious';
    case 'HIGH_RISK':
      return 'High Risk';
    case 'MALICIOUS':
      return 'Malicious';
    case 'INCONCLUSIVE':
      return 'Inconclusive';
  }
}

export function verdictColor(verdict: Verdict): string {
  switch (verdict) {
    case 'LIKELY_BENIGN':
      return 'text-success';
    case 'SUSPICIOUS':
      return 'text-warning';
    case 'HIGH_RISK':
      return 'text-orange-400';
    case 'MALICIOUS':
      return 'text-destructive';
    case 'INCONCLUSIVE':
      return 'text-muted-foreground';
  }
}
