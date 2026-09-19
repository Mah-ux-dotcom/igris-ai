'use client';

import { useEffect, useState } from 'react';
import Link from 'next/link';
import {
  LayoutDashboard,
  ScanLine,
  AlertTriangle,
  Shield,
  TrendingUp,
  Mail,
  MessageSquare,
  AudioLines,
  FileText,
  Link2,
  ArrowRight,
  Activity,
} from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { RiskBadge } from '@/components/shared/risk-badge';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { EmptyState } from '@/components/shared/empty-state';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';

interface DashboardData {
  stats: {
    totalScans: number;
    threatsDetected: number;
    criticalThreats: number;
    activeIncidents: number;
    containedThreats: number;
    suspiciousArtifacts: number;
  };
  categoryCounts: Record<string, number>;
  typeCounts: Record<string, number>;
  recentScans: Array<{
    id: string;
    scan_type: string;
    input_summary: string | null;
    risk_score: number;
    risk_band: string;
    threat_category: string | null;
    created_at: string;
  }>;
  recentCases: Array<{
    id: string;
    case_number: string;
    title: string;
    status: string;
    severity: string;
    correlated_risk_score: number;
    created_at: string;
  }>;
}

const scanTypeIcons: Record<string, React.ComponentType<{ className?: string }>> = {
  email: Mail,
  text: MessageSquare,
  audio: AudioLines,
  file: FileText,
  link: Link2,
};

export default function DashboardPage() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/dashboard')
      .then(async (r) => {
        if (!r.ok) throw new Error('Failed to load dashboard data');
        return r.json();
      })
      .then(setData)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div>
        <PageHeader
          title="Dashboard"
          description="Security operations overview"
          icon={<LayoutDashboard className="h-5 w-5" />}
        />
        <LoadingSpinner label="Loading dashboard..." className="py-20" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <div>
        <PageHeader
          title="Dashboard"
          description="Security operations overview"
          icon={<LayoutDashboard className="h-5 w-5" />}
        />
        <EmptyState
          icon={<AlertTriangle className="h-6 w-6" />}
          title="Unable to load dashboard data"
          description={error || 'Please try refreshing the page.'}
        />
      </div>
    );
  }

  const { stats } = data;
  const hasData = stats.totalScans > 0;

  const statCards = [
    { label: 'Total Scans', value: stats.totalScans, icon: ScanLine, color: 'text-primary' },
    { label: 'Threats Detected', value: stats.threatsDetected, icon: AlertTriangle, color: 'text-destructive' },
    { label: 'Critical Threats', value: stats.criticalThreats, icon: Shield, color: 'text-orange-400' },
    { label: 'Active Incidents', value: stats.activeIncidents, icon: Activity, color: 'text-warning' },
    { label: 'Contained', value: stats.containedThreats, icon: Shield, color: 'text-success' },
    { label: 'Suspicious', value: stats.suspiciousArtifacts, icon: TrendingUp, color: 'text-yellow-400' },
  ];

  return (
    <div>
      <PageHeader
        title="Dashboard"
        description="Security operations overview — powered by persisted scan and case data"
        icon={<LayoutDashboard className="h-5 w-5" />}
        action={
          <Link href="/scanner/email">
            <Button size="sm" className="gap-2">
              <ScanLine className="h-4 w-4" />
              New Scan
            </Button>
          </Link>
        }
      />

      {!hasData && (
        <Card className="p-6 mb-6 border-primary/20 bg-primary/[0.02]">
          <div className="flex items-start gap-4">
            <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 border border-primary/20 shrink-0">
              <ScanLine className="h-5 w-5 text-primary" />
            </div>
            <div className="flex-1">
              <h3 className="text-sm font-semibold mb-1">No scans yet</h3>
              <p className="text-xs text-muted-foreground mb-3">
                Run your first scan to start populating the dashboard with real data.
                Try the email scanner with a suspicious message, or use a demo scenario.
              </p>
              <div className="flex flex-wrap gap-2">
                <Link href="/scanner/email">
                  <Button size="sm" variant="outline" className="gap-1.5 text-xs">
                    <Mail className="h-3.5 w-3.5" /> Scan Email
                  </Button>
                </Link>
                <Link href="/scanner/link">
                  <Button size="sm" variant="outline" className="gap-1.5 text-xs">
                    <Link2 className="h-3.5 w-3.5" /> Scan Link
                  </Button>
                </Link>
                <Link href="/scanner/audio">
                  <Button size="sm" variant="outline" className="gap-1.5 text-xs">
                    <AudioLines className="h-3.5 w-3.5" /> Scan Audio
                  </Button>
                </Link>
              </div>
            </div>
          </div>
        </Card>
      )}

      {/* Stat cards */}
      <div className="grid gap-3 grid-cols-2 md:grid-cols-3 lg:grid-cols-6 mb-6">
        {statCards.map((stat) => (
          <Card key={stat.label} className="p-4">
            <div className="flex items-center justify-between mb-2">
              <stat.icon className={`h-4 w-4 ${stat.color}`} />
            </div>
            <div className="text-2xl font-bold tabular-nums">{stat.value}</div>
            <div className="text-[10px] text-muted-foreground uppercase tracking-wider mt-0.5">
              {stat.label}
            </div>
          </Card>
        ))}
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        {/* Recent scans */}
        <div className="lg:col-span-2">
          <Card className="p-5">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-sm font-semibold uppercase tracking-wider">Recent Scans</h3>
              <Link href="/scans" className="text-xs text-primary hover:underline">
                View all
              </Link>
            </div>
            {data.recentScans.length === 0 ? (
              <EmptyState
                icon={<ScanLine className="h-6 w-6" />}
                title="No scans yet"
                description="Run a scan to see results here."
              />
            ) : (
              <div className="space-y-2">
                {data.recentScans.map((scan) => {
                  const Icon = scanTypeIcons[scan.scan_type] || ScanLine;
                  return (
                    <Link
                      key={scan.id}
                      href={`/scanner/${scan.scan_type}?scan=${scan.id}`}
                      className="flex items-center gap-3 rounded-md p-2.5 hover:bg-secondary/40 transition-colors group"
                    >
                      <div className="flex h-8 w-8 items-center justify-center rounded-md bg-secondary/50 shrink-0">
                        <Icon className="h-4 w-4 text-primary" />
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="text-sm font-medium truncate">
                          {scan.input_summary || scan.scan_type}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {scan.threat_category?.replace(/_/g, ' ') || 'scan'} ·{' '}
                          {new Date(scan.created_at).toLocaleString(undefined, {
                            month: 'short',
                            day: 'numeric',
                            hour: '2-digit',
                            minute: '2-digit',
                          })}
                        </div>
                      </div>
                      <RiskBadge score={scan.risk_score} band={scan.risk_band} size="sm" />
                      <ArrowRight className="h-3 w-3 text-muted-foreground opacity-0 group-hover:opacity-100 transition-opacity" />
                    </Link>
                  );
                })}
              </div>
            )}
          </Card>
        </div>

        {/* Threat categories + scan types */}
        <div className="space-y-4">
          <Card className="p-5">
            <h3 className="text-sm font-semibold uppercase tracking-wider mb-3">Threat Categories</h3>
            {Object.keys(data.categoryCounts).length === 0 ? (
              <p className="text-xs text-muted-foreground">No data yet.</p>
            ) : (
              <div className="space-y-2">
                {Object.entries(data.categoryCounts)
                  .sort(([, a], [, b]) => b - a)
                  .map(([cat, count]) => (
                    <div key={cat} className="flex items-center justify-between text-xs">
                      <span className="text-muted-foreground capitalize">
                        {cat.replace(/_/g, ' ')}
                      </span>
                      <Badge variant="secondary" className="tabular-nums">{count}</Badge>
                    </div>
                  ))}
              </div>
            )}
          </Card>

          <Card className="p-5">
            <h3 className="text-sm font-semibold uppercase tracking-wider mb-3">Scan Types</h3>
            {Object.keys(data.typeCounts).length === 0 ? (
              <p className="text-xs text-muted-foreground">No data yet.</p>
            ) : (
              <div className="space-y-2">
                {Object.entries(data.typeCounts).map(([type, count]) => {
                  const Icon = scanTypeIcons[type] || ScanLine;
                  return (
                    <Link
                      key={type}
                      href={`/scanner/${type}`}
                      className="flex items-center justify-between text-xs hover:text-primary transition-colors"
                    >
                      <span className="flex items-center gap-2 capitalize">
                        <Icon className="h-3.5 w-3.5" />
                        {type}
                      </span>
                      <Badge variant="secondary" className="tabular-nums">{count}</Badge>
                    </Link>
                  );
                })}
              </div>
            )}
          </Card>
        </div>
      </div>

      {/* Recent cases */}
      {data.recentCases.length > 0 && (
        <Card className="p-5 mt-6">
          <div className="flex items-center justify-between mb-4">
            <h3 className="text-sm font-semibold uppercase tracking-wider">Recent Investigations</h3>
            <Link href="/cases" className="text-xs text-primary hover:underline">
              View all cases
            </Link>
          </div>
          <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
            {data.recentCases.map((c) => (
              <Link
                key={c.id}
                href={`/cases/${c.id}`}
                className="rounded-md border border-border/60 p-4 hover:border-primary/30 hover:bg-primary/5 transition-all group"
              >
                <div className="flex items-center justify-between mb-2">
                  <Badge variant="outline" className="text-[10px] font-mono">{c.case_number}</Badge>
                  <Badge
                    variant={
                      c.status === 'resolved' ? 'default' :
                      c.status === 'contained' ? 'secondary' :
                      c.status === 'investigating' ? 'secondary' : 'destructive'
                    }
                    className="text-[9px] uppercase"
                  >
                    {c.status}
                  </Badge>
                </div>
                <div className="text-sm font-medium truncate group-hover:text-primary transition-colors">
                  {c.title}
                </div>
                <div className="flex items-center justify-between mt-2">
                  <span className="text-xs text-muted-foreground capitalize">{c.severity}</span>
                  {c.correlated_risk_score > 0 && (
                    <RiskBadge score={c.correlated_risk_score} band={
                      c.correlated_risk_score >= 75 ? 'critical' :
                      c.correlated_risk_score >= 50 ? 'high' :
                      c.correlated_risk_score >= 25 ? 'moderate' : 'low'
                    } size="sm" />
                  )}
                </div>
              </Link>
            ))}
          </div>
        </Card>
      )}
    </div>
  );
}
