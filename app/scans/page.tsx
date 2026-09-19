'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import { ScanLine, Search, Mail, MessageSquare, AudioLines, FileText, Link2 } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { RiskBadge } from '@/components/shared/risk-badge';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { EmptyState } from '@/components/shared/empty-state';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';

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
  created_at: string;
}

export default function ScansPage() {
  const [scans, setScans] = useState<ScanRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');

  useEffect(() => {
    fetch('/api/scans')
      .then((r) => r.json())
      .then((data) => setScans(data.scans || []))
      .finally(() => setLoading(false));
  }, []);

  const filtered = scans.filter((s) => {
    const matchesSearch = !search ||
      s.input_summary?.toLowerCase().includes(search.toLowerCase()) ||
      s.threat_category?.toLowerCase().includes(search.toLowerCase());
    const matchesType = typeFilter === 'all' || s.scan_type === typeFilter;
    return matchesSearch && matchesType;
  });

  if (loading) {
    return (
      <div>
        <PageHeader title="All Scans" icon={<ScanLine className="h-5 w-5" />} />
        <LoadingSpinner label="Loading scans..." className="py-20" />
      </div>
    );
  }

  return (
    <div>
      <PageHeader
        title="All Scans"
        description="Complete history of analyzed artifacts"
        icon={<ScanLine className="h-5 w-5" />}
      />

      {scans.length === 0 ? (
        <EmptyState
          icon={<ScanLine className="h-6 w-6" />}
          title="No scans yet"
          description="Run a scan from any scanner to see results here."
        />
      ) : (
        <>
          <div className="flex gap-3 mb-4">
            <div className="relative flex-1 max-w-sm">
              <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
              <Input
                placeholder="Search scans..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="pl-9"
              />
            </div>
            <Select value={typeFilter} onValueChange={setTypeFilter}>
              <SelectTrigger className="w-36">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">All Types</SelectItem>
                <SelectItem value="email">Email</SelectItem>
                <SelectItem value="text">Text</SelectItem>
                <SelectItem value="link">Link</SelectItem>
                <SelectItem value="audio">Audio</SelectItem>
                <SelectItem value="file">File</SelectItem>
              </SelectContent>
            </Select>
          </div>

          <Card className="overflow-hidden">
            <div className="divide-y divide-border">
              {filtered.map((scan) => {
                const Icon = scanTypeIcons[scan.scan_type] || ScanLine;
                return (
                  <Link
                    key={scan.id}
                    href={`/scanner/${scan.scan_type}?scan=${scan.id}`}
                    className="flex items-center gap-3 p-3.5 hover:bg-secondary/40 transition-colors group"
                  >
                    <div className="flex h-9 w-9 items-center justify-center rounded-md bg-primary/10 shrink-0">
                      <Icon className="h-4 w-4 text-primary" />
                    </div>
                    <div className="flex-1 min-w-0">
                      <div className="text-sm font-medium truncate">
                        {scan.input_summary || scan.scan_type}
                      </div>
                      <div className="flex items-center gap-2 text-xs text-muted-foreground mt-0.5">
                        <Badge variant="outline" className="text-[9px] capitalize">{scan.scan_type}</Badge>
                        {scan.threat_category && (
                          <span>{scan.threat_category.replace(/_/g, ' ')}</span>
                        )}
                        <span>·</span>
                        <span>
                          {new Date(scan.created_at).toLocaleString(undefined, {
                            month: 'short', day: 'numeric',
                            hour: '2-digit', minute: '2-digit',
                          })}
                        </span>
                      </div>
                    </div>
                    <RiskBadge score={scan.risk_score} band={scan.risk_band} size="sm" />
                  </Link>
                );
              })}
            </div>
          </Card>
        </>
      )}
    </div>
  );
}
