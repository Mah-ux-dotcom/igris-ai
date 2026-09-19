'use client';

import { useState, useEffect } from 'react';
import { BarChart3, TrendingUp, Activity } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { EmptyState } from '@/components/shared/empty-state';
import { Card } from '@/components/ui/card';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Legend,
} from 'recharts';

interface AnalyticsData {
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
    risk_score: number;
    risk_band: string;
    created_at: string;
  }>;
  recentCases: Array<{ id: string; status: string; severity: string; }>;
}

const PIE_COLORS = ['hsl(199, 89%, 48%)', 'hsl(142, 71%, 45%)', 'hsl(38, 92%, 50%)', 'hsl(0, 72%, 51%)', 'hsl(280, 65%, 65%)'];

export default function AnalyticsPage() {
  const [data, setData] = useState<AnalyticsData | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    fetch('/api/dashboard')
      .then((r) => r.json())
      .then(setData)
      .finally(() => setLoading(false));
  }, []);

  if (loading) {
    return (
      <div>
        <PageHeader title="Analytics" icon={<BarChart3 className="h-5 w-5" />} />
        <LoadingSpinner label="Loading analytics..." className="py-20" />
      </div>
    );
  }

  if (!data || data.stats.totalScans === 0) {
    return (
      <div>
        <PageHeader title="Analytics" icon={<BarChart3 className="h-5 w-5" />} />
        <EmptyState
          icon={<BarChart3 className="h-6 w-6" />}
          title="No data to analyze yet"
          description="Run scans to generate analytics data. Charts and trends will appear here as you use Igris."
        />
      </div>
    );
  }

  const typeData = Object.entries(data.typeCounts).map(([name, value]) => ({ name, value }));
  const categoryData = Object.entries(data.categoryCounts)
    .sort(([, a], [, b]) => b - a)
    .slice(0, 8)
    .map(([name, value]) => ({ name: name.replace(/_/g, ' '), value }));

  // Risk distribution from recent scans
  const riskBands = { low: 0, moderate: 0, high: 0, critical: 0 };
  data.recentScans.forEach((s) => {
    if (riskBands[s.risk_band as keyof typeof riskBands] !== undefined) {
      riskBands[s.risk_band as keyof typeof riskBands]++;
    }
  });
  const riskData = Object.entries(riskBands).map(([name, value]) => ({ name, value }));

  return (
    <div>
      <PageHeader
        title="Analytics"
        description="Threat trends and scan distribution from persisted data"
        icon={<BarChart3 className="h-5 w-5" />}
      />

      <div className="grid gap-6 lg:grid-cols-2 mb-6">
        {/* Scan types */}
        <Card className="p-5">
          <h3 className="text-sm font-semibold uppercase tracking-wider mb-4">Scans by Type</h3>
          <ResponsiveContainer width="100%" height={250}>
            <BarChart data={typeData}>
              <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
              <XAxis dataKey="name" stroke="hsl(var(--muted-foreground))" fontSize={12} />
              <YAxis stroke="hsl(var(--muted-foreground))" fontSize={12} allowDecimals={false} />
              <Tooltip
                contentStyle={{
                  backgroundColor: 'hsl(var(--card))',
                  border: '1px solid hsl(var(--border))',
                  borderRadius: '8px',
                }}
              />
              <Bar dataKey="value" fill="hsl(var(--primary))" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </Card>

        {/* Risk distribution */}
        <Card className="p-5">
          <h3 className="text-sm font-semibold uppercase tracking-wider mb-4">Risk Distribution</h3>
          <ResponsiveContainer width="100%" height={250}>
            <PieChart>
              <Pie
                data={riskData}
                cx="50%"
                cy="50%"
                innerRadius={60}
                outerRadius={90}
                paddingAngle={3}
                dataKey="value"
              >
                {riskData.map((_, index) => (
                  <Cell key={`cell-${index}`} fill={PIE_COLORS[index % PIE_COLORS.length]} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  backgroundColor: 'hsl(var(--card))',
                  border: '1px solid hsl(var(--border))',
                  borderRadius: '8px',
                }}
              />
              <Legend
                verticalAlign="bottom"
                iconType="circle"
                wrapperStyle={{ fontSize: '12px', color: 'hsl(var(--muted-foreground))' }}
              />
            </PieChart>
          </ResponsiveContainer>
        </Card>
      </div>

      {/* Threat categories */}
      <Card className="p-5 mb-6">
        <h3 className="text-sm font-semibold uppercase tracking-wider mb-4">Threat Categories</h3>
        <ResponsiveContainer width="100%" height={300}>
          <BarChart data={categoryData} layout="vertical">
            <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" />
            <XAxis type="number" stroke="hsl(var(--muted-foreground))" fontSize={12} allowDecimals={false} />
            <YAxis
              type="category"
              dataKey="name"
              stroke="hsl(var(--muted-foreground))"
              fontSize={11}
              width={130}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: 'hsl(var(--card))',
                border: '1px solid hsl(var(--border))',
                borderRadius: '8px',
              }}
            />
            <Bar dataKey="value" fill="hsl(var(--chart-3))" radius={[0, 4, 4, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </Card>

      {/* Summary stats */}
      <div className="grid gap-4 grid-cols-2 md:grid-cols-4">
        {[
          { label: 'Total Scans', value: data.stats.totalScans, icon: Activity },
          { label: 'Threats Detected', value: data.stats.threatsDetected, icon: TrendingUp },
          { label: 'Critical', value: data.stats.criticalThreats, icon: TrendingUp },
          { label: 'Active Incidents', value: data.stats.activeIncidents, icon: Activity },
        ].map((s) => (
          <Card key={s.label} className="p-4">
            <s.icon className="h-4 w-4 text-primary mb-2" />
            <div className="text-2xl font-bold tabular-nums">{s.value}</div>
            <div className="text-[10px] text-muted-foreground uppercase tracking-wider mt-0.5">
              {s.label}
            </div>
          </Card>
        ))}
      </div>
    </div>
  );
}
