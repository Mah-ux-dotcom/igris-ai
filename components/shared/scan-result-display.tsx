'use client';

import { ScanResult, Verdict, verdictColor } from '@/lib/types';
import { RiskBadge } from '@/components/shared/risk-badge';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Progress } from '@/components/ui/progress';
import {
  AlertTriangle,
  Shield,
  CheckCircle2,
  Lightbulb,
  FileWarning,
  Brain,
  Eye,
  ArrowRight,
  HelpCircle,
  Clock,
} from 'lucide-react';
import { cn } from '@/lib/utils';

interface ScanResultDisplayProps {
  result: ScanResult;
  scanId?: string;
  compact?: boolean;
}

const verdictIcon: Record<Verdict, React.ComponentType<{ className?: string }>> = {
  LIKELY_BENIGN: CheckCircle2,
  SUSPICIOUS: AlertTriangle,
  HIGH_RISK: AlertTriangle,
  MALICIOUS: AlertTriangle,
  INCONCLUSIVE: HelpCircle,
};

export function ScanResultDisplay({ result, scanId, compact }: ScanResultDisplayProps) {
  const bandColor: Record<string, string> = {
    low: 'text-success',
    moderate: 'text-warning',
    high: 'text-orange-400',
    critical: 'text-destructive',
  };

  const barColor: Record<string, string> = {
    low: 'bg-success',
    moderate: 'bg-warning',
    high: 'bg-orange-500',
    critical: 'bg-destructive',
  };

  const VerdictIcon = verdictIcon[result.verdict] || HelpCircle;
  const vColor = verdictColor(result.verdict);

  return (
    <div className="space-y-4 animate-slide-up">
      {/* Verdict + Risk */}
      <Card className="p-5 border-border/60">
        <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2">
              <VerdictIcon className={cn('h-5 w-5', vColor)} />
              <span className="text-xs uppercase tracking-wider text-muted-foreground">
                Verdict
              </span>
              <span className={cn('text-xs font-bold uppercase tracking-wider', vColor)}>
                {result.verdictLabel}
              </span>
            </div>
            <p className="text-sm font-medium leading-snug text-foreground/90">
              {result.explanation.split('\n')[0].slice(0, 200) || result.verdictLabel}
            </p>
            <div className="flex items-center gap-2 pt-1">
              <Badge variant="outline" className="text-[10px] uppercase">
                {result.threatCategory.replace(/_/g, ' ')}
              </Badge>
              <Badge variant="secondary" className="text-[10px]">
                Confidence {Math.round(result.confidence * 100)}%
              </Badge>
            </div>
          </div>

          <div className="shrink-0 space-y-2 md:text-right">
            <div className="flex items-center gap-2 md:justify-end">
              <span className="text-xs text-muted-foreground">Risk Score</span>
              <span className={cn('text-2xl font-bold tabular-nums', bandColor[result.riskBand])}>
                {result.riskScore}
              </span>
              <span className="text-sm text-muted-foreground">/100</span>
            </div>
            <RiskBadge score={result.riskScore} band={result.riskBand} size="md" showScore={false} />
            <div className="w-full md:w-48">
              <Progress
                value={result.riskScore}
                className={cn('h-1.5', barColor[result.riskBand])}
              />
            </div>
          </div>
        </div>
      </Card>

      {/* Evidence breakdown */}
      {result.evidence.length > 0 && (
        <Card className="p-5 border-border/60">
          <div className="flex items-center gap-2 mb-3">
            <FileWarning className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">
              Observed Evidence ({result.evidence.length})
            </h3>
          </div>
          <div className="space-y-2">
            {result.evidence.map((ev, i) => (
              <div
                key={i}
                className="flex items-start gap-3 rounded-md bg-secondary/30 p-3 text-sm"
              >
                <div className="flex h-6 min-w-6 items-center justify-center rounded bg-primary/10 px-1.5 text-xs font-bold text-primary tabular-nums">
                  +{ev.weight}
                </div>
                <div className="flex-1">
                  <div className="font-medium">{ev.label}</div>
                  <div className="text-xs text-muted-foreground mt-0.5">{ev.detail}</div>
                </div>
                <Badge variant="outline" className="text-[9px] uppercase shrink-0">
                  {ev.category.replace(/_/g, ' ')}
                </Badge>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* No evidence state */}
      {result.evidence.length === 0 && (
        <Card className="p-5 border-border/40 bg-muted/20">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-muted-foreground" />
            <p className="text-sm text-muted-foreground">
              No significant indicators detected in the analyzed artifact. This does not guarantee safety — see limitations below.
            </p>
          </div>
        </Card>
      )}

      {/* Indicators */}
      {result.indicators.length > 0 && !compact && (
        <Card className="p-5 border-border/60">
          <div className="flex items-center gap-2 mb-3">
            <Eye className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">
              Indicators ({result.indicators.length})
            </h3>
          </div>
          <div className="flex flex-wrap gap-2">
            {result.indicators.map((ind, i) => {
              const sevColor: Record<string, string> = {
                info: 'border-border text-muted-foreground',
                low: 'border-success/30 text-success',
                medium: 'border-warning/30 text-warning',
                high: 'border-orange-500/30 text-orange-400',
                critical: 'border-destructive/30 text-destructive',
              };
              return (
                <div
                  key={i}
                  className={cn(
                    'flex items-center gap-2 rounded-md border px-3 py-1.5 text-xs',
                    sevColor[ind.severity] || sevColor.info,
                  )}
                >
                  <span className="font-medium uppercase">{ind.type.replace(/_/g, ' ')}</span>
                  <span className="text-muted-foreground">·</span>
                  <span className="truncate max-w-[200px] font-mono">{ind.value}</span>
                </div>
              );
            })}
          </div>
        </Card>
      )}

      {/* LLM Reasoning */}
      {result.llmReasoning && (
        <Card className="p-5 border-primary/20 bg-primary/[0.02]">
          <div className="flex items-center gap-2 mb-3">
            <Brain className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">AI Reasoning</h3>
            <Badge variant="outline" className="text-[9px] ml-1">
              LLM
            </Badge>
          </div>
          <div className="text-sm leading-relaxed text-foreground/90 whitespace-pre-wrap">
            {result.llmReasoning}
          </div>
        </Card>
      )}

      {/* Explanation fallback */}
      {!result.llmReasoning && result.explanation && (
        <Card className="p-5 border-border/60">
          <div className="flex items-center gap-2 mb-2">
            <Lightbulb className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">Analysis Summary</h3>
          </div>
          <p className="text-sm leading-relaxed text-foreground/80">{result.explanation}</p>
        </Card>
      )}

      {/* Recommended Actions */}
      {result.recommendedActions.length > 0 && (
        <Card className="p-5 border-border/60">
          <div className="flex items-center gap-2 mb-3">
            <Shield className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">
              Recommended Actions
            </h3>
          </div>
          <div className="space-y-2">
            {result.recommendedActions.map((action, i) => (
              <div
                key={i}
                className="flex items-start gap-3 rounded-md bg-secondary/30 p-3 text-sm"
              >
                <ArrowRight className="h-4 w-4 text-primary shrink-0 mt-0.5" />
                <div className="flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-medium">{action.action}</span>
                    <Badge
                      variant={action.type === 'simulation' ? 'destructive' : 'secondary'}
                      className="text-[9px] uppercase"
                    >
                      {action.type}
                    </Badge>
                  </div>
                  <div className="text-xs text-muted-foreground mt-0.5">{action.detail}</div>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Limitations — always visible */}
      {result.limitations.length > 0 && (
        <Card className="p-4 border-border/40 bg-muted/20">
          <div className="flex items-center gap-2 mb-2">
            <HelpCircle className="h-3.5 w-3.5 text-muted-foreground" />
            <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
              Limitations & Unknowns
            </span>
          </div>
          <ul className="space-y-1">
            {result.limitations.map((lim, i) => (
              <li key={i} className="text-xs text-muted-foreground flex items-start gap-2">
                <span className="text-muted-foreground/50">•</span>
                {lim}
              </li>
            ))}
          </ul>
        </Card>
      )}

      {/* Analysis timestamps */}
      {result.analysisStartedAt && result.analysisCompletedAt && (
        <div className="flex items-center gap-2 text-[10px] text-muted-foreground/60 px-1">
          <Clock className="h-3 w-3" />
          <span>
            Analysis: {new Date(result.analysisStartedAt).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
            {' → '}
            {new Date(result.analysisCompletedAt).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
          </span>
        </div>
      )}
    </div>
  );
}
