'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import { Shield, AlertTriangle, ArrowRight, Mail, MessageSquare, AudioLines, FileText, Link2, ScanLine } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { RiskBadge } from '@/components/shared/risk-badge';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { EmptyState } from '@/components/shared/empty-state';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

const scanTypeIcons: Record<string, React.ComponentType<{ className?: string }>> = {
  email: Mail,
  text: MessageSquare,
  audio: AudioLines,
  file: FileText,
  link: Link2,
};

interface ScanRow {
  id: string;
  scan_type: string;
  input_summary: string | null;
  risk_score: number;
  risk_band: string;
  threat_category: string | null;
  recommended_actions: Array<{ action: string; type: string; detail: string }>;
  created_at: string;
}

export default function ResponseCenterPage() {
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch('/api/scans')
      .then((r) => r.json())
      .then((data) => {
        // Only show scans with risk >= moderate
        const actionable = (data.scans || []).filter((s: ScanRow) => s.risk_score >= 25);
        setScans(actionable);
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div>
        <PageHeader title="Response Center" icon={<Shield className="h-5 w-5" />} />
        <LoadingSpinner label="Loading response items..." className="py-20" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="Response Center"
        description="Recommended defensive actions for detected threats"
        icon={<Shield className="h-5 w-5" />}
      />

      <Card className="p-4 mb-6 border-border/40 bg-muted/20">
        <div className="flex items-start gap-3">
          <AlertTriangle className="h-4 w-4 text-warning shrink-0 mt-0.5" />
          <p className="text-xs text-muted-foreground">
            <span className="font-medium text-foreground/80">Simulated actions.</span> Unless an actual
            integration exists, response actions are labeled as <Badge variant="secondary" className="text-[9px] mx-1">Recommendation</Badge>
            or <Badge variant="destructive" className="text-[9px] mx-1">Simulation</Badge>.
            Igris does not pretend to block emails or disable accounts if no real integration exists.
          </p>
        </div>
      </Card>

      {scans.length === 0 ? (
        <EmptyState
          icon={<Shield className="h-6 w-6" />}
          title="No actionable threats"
          description="Run scans to detect threats. Threats with moderate or higher risk will appear here with recommended responses."
          action={
            <Link href="/scanner/email">
              <Button size="sm" className="gap-2">
                <ScanLine className="h-4 w-4" />
                Run a Scan
              </Button>
            </Link>
          }
        />
      ) : (
        <div className="space-y-3">
          {scans.map((scan) => {
            const Icon = scanTypeIcons[scan.scan_type] || ScanLine;
            return (
              <Card key={scan.id} className="p-4">
                <div className="flex items-start gap-4">
                  <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 shrink-0">
                    <Icon className="h-5 w-5 text-primary" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-1">
                      <span className="text-sm font-medium truncate">
                        {scan.input_summary || scan.scan_type}
                      </span>
                      <RiskBadge score={scan.risk_score} band={scan.risk_band} size="sm" />
                    </div>
                    <div className="text-xs text-muted-foreground mb-3">
                      {scan.threat_category?.replace(/_/g, ' ')} ·{' '}
                      {new Date(scan.created_at).toLocaleString(undefined, {
                        month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
                      })}
                    </div>

                    {scan.recommended_actions && scan.recommended_actions.length > 0 && (
                      <div className="space-y-1.5">
                        {scan.recommended_actions.map((action, i) => (
                          <div key={i} className="flex items-start gap-2 text-xs">
                            <ArrowRight className="h-3 w-3 text-primary shrink-0 mt-0.5" />
                            <div className="flex-1">
                              <span className="font-medium">{action.action}</span>
                              <Badge
                                variant={action.type === 'simulation' ? 'destructive' : 'secondary'}
                                className="text-[9px] uppercase ml-2"
                              >
                                {action.type}
                              </Badge>
                              <div className="text-muted-foreground mt-0.5">{action.detail}</div>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                  <Link href={`/scanner/${scan.scan_type}?scan=${scan.id}`}>
                    <Button size="sm" variant="ghost" className="shrink-0 gap-1">
                      Details
                      <ArrowRight className="h-3 w-3" />
                    </Button>
                  </Link>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
