'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import { AlertTriangle, FolderCog } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { RiskBadge } from '@/components/shared/risk-badge';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { EmptyState } from '@/components/shared/empty-state';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { CaseRow } from '@/lib/types';

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState<CaseRow[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch('/api/cases')
      .then((r) => r.json())
      .then((data) => {
        // Incidents are cases that have correlated risk or are in active status
        const incidentCases = (data.cases || []).filter(
          (c: CaseRow) => c.correlated_risk_score > 0 || c.status === 'investigating' || c.status === 'open',
        );
        setIncidents(incidentCases);
      })
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div>
        <PageHeader title="Incidents" icon={<AlertTriangle className="h-5 w-5" />} />
        <LoadingSpinner label="Loading incidents..." className="py-20" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="Incidents"
        description="Active and historical security incidents from case correlations"
        icon={<AlertTriangle className="h-5 w-5" />}
      />

      {incidents.length === 0 ? (
        <EmptyState
          icon={<AlertTriangle className="h-6 w-6" />}
          title="No incidents"
          description="Run correlation analysis on cases with multiple artifacts to generate incidents."
          action={
            <Link href="/cases">
              <Badge variant="outline" className="cursor-pointer">View Cases</Badge>
            </Link>
          }
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {incidents.map((c) => (
            <Link key={c.id} href={`/cases/${c.id}`}>
              <Card className="p-4 h-full transition-all hover:border-primary/30 hover:bg-primary/5">
                <div className="flex items-center justify-between mb-2">
                  <Badge variant="outline" className="font-mono text-[10px]">{c.case_number}</Badge>
                  <Badge
                    variant={c.status === 'resolved' ? 'default' : c.status === 'contained' ? 'secondary' : 'destructive'}
                    className="text-[9px] uppercase"
                  >
                    {c.status}
                  </Badge>
                </div>
                <h3 className="text-sm font-semibold truncate">{c.title}</h3>
                {c.correlation_summary && (
                  <p className="text-xs text-muted-foreground mt-1 line-clamp-3">
                    {c.correlation_summary.slice(0, 150)}...
                  </p>
                )}
                <div className="flex items-center justify-between mt-3">
                  <span className="text-xs text-muted-foreground capitalize">{c.severity}</span>
                  {c.correlated_risk_score > 0 && (
                    <RiskBadge
                      score={c.correlated_risk_score}
                      band={
                        c.correlated_risk_score >= 75 ? 'critical' :
                        c.correlated_risk_score >= 50 ? 'high' :
                        c.correlated_risk_score >= 25 ? 'moderate' : 'low'
                      }
                      size="sm"
                    />
                  )}
                </div>
              </Card>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
