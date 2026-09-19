'use client';

import { useState, useEffect } from 'react';
import Link from 'next/link';
import { FolderCog, Plus, AlertTriangle, Search } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { RiskBadge } from '@/components/shared/risk-badge';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { EmptyState } from '@/components/shared/empty-state';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { CaseRow } from '@/lib/types';
import { toast } from 'sonner';

export default function CasesPage() {
  const [cases, setCases] = useState<CaseRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newDescription, setNewDescription] = useState('');
  const [newSeverity, setNewSeverity] = useState('medium');
  const [creating, setCreating] = useState(false);
  const [search, setSearch] = useState('');

  const fetchCases = () => {
    fetch('/api/cases')
      .then((r) => r.json())
      .then((data) => setCases(data.cases || []))
      .catch((e) => toast.error('Failed to load cases: ' + e.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    fetchCases();
  }, []);

  const handleCreate = async () => {
    if (!newTitle) {
      toast.error('Case title is required');
      return;
    }

    setCreating(true);
    try {
      const res = await fetch('/api/cases', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: newTitle,
          description: newDescription,
          severity: newSeverity,
        }),
      });

      if (!res.ok) throw new Error('Failed to create case');

      toast.success('Case created');
      setNewTitle('');
      setNewDescription('');
      setNewSeverity('medium');
      setDialogOpen(false);
      fetchCases();
    } catch (e) {
      toast.error('Failed to create case: ' + (e instanceof Error ? e.message : ''));
    } finally {
      setCreating(false);
    }
  };

  const filtered = cases.filter(
    (c) =>
      c.title.toLowerCase().includes(search.toLowerCase()) ||
      c.case_number.toLowerCase().includes(search.toLowerCase()),
  );

  const statusColor: Record<string, string> = {
    open: 'destructive',
    investigating: 'secondary',
    contained: 'secondary',
    resolved: 'default',
  };

  return (
    <div>
      <PageHeader
        title="Cases"
        description="Investigation cases — group multiple artifacts and correlate threats"
        icon={<FolderCog className="h-5 w-5" />}
        action={
          <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
            <DialogTrigger asChild>
              <Button size="sm" className="gap-2">
                <Plus className="h-4 w-4" />
                New Case
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Create New Case</DialogTitle>
              </DialogHeader>
              <div className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="title">Title</Label>
                  <Input
                    id="title"
                    placeholder="e.g., Executive impersonation campaign Q3"
                    value={newTitle}
                    onChange={(e) => setNewTitle(e.target.value)}
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="desc">Description</Label>
                  <Textarea
                    id="desc"
                    placeholder="Brief description of the investigation..."
                    value={newDescription}
                    onChange={(e) => setNewDescription(e.target.value)}
                    rows={3}
                  />
                </div>
                <div className="space-y-2">
                  <Label>Severity</Label>
                  <Select value={newSeverity} onValueChange={setNewSeverity}>
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="low">Low</SelectItem>
                      <SelectItem value="medium">Medium</SelectItem>
                      <SelectItem value="high">High</SelectItem>
                      <SelectItem value="critical">Critical</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
                <Button onClick={handleCreate} disabled={creating} className="w-full">
                  {creating ? <LoadingSpinner label="Creating..." /> : 'Create Case'}
                </Button>
              </div>
            </DialogContent>
          </Dialog>
        }
      />

      {cases.length > 0 && (
        <div className="mb-4 relative max-w-sm">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
          <Input
            placeholder="Search cases..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="pl-9"
          />
        </div>
      )}

      {loading ? (
        <LoadingSpinner label="Loading cases..." className="py-20" />
      ) : filtered.length === 0 ? (
        <EmptyState
          icon={<FolderCog className="h-6 w-6" />}
          title={search ? 'No matching cases' : 'No cases yet'}
          description={search ? 'Try a different search term.' : 'Create a case to start grouping artifacts and correlating threats.'}
          action={
            !search && (
              <Button size="sm" className="gap-2" onClick={() => setDialogOpen(true)}>
                <Plus className="h-4 w-4" />
                Create First Case
              </Button>
            )
          }
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
          {filtered.map((c) => (
            <Link
              key={c.id}
              href={`/cases/${c.id}`}
              className="group"
            >
              <Card className="p-4 h-full transition-all hover:border-primary/30 hover:bg-primary/5">
                <div className="flex items-center justify-between mb-2">
                  <Badge variant="outline" className="text-[10px] font-mono">
                    {c.case_number}
                  </Badge>
                  <Badge
                    variant={statusColor[c.status] as 'default' | 'secondary' | 'destructive' | 'outline'}
                    className="text-[9px] uppercase"
                  >
                    {c.status}
                  </Badge>
                </div>
                <h3 className="text-sm font-semibold truncate group-hover:text-primary transition-colors">
                  {c.title}
                </h3>
                {c.description && (
                  <p className="text-xs text-muted-foreground mt-1 line-clamp-2">{c.description}</p>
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
                <div className="text-[10px] text-muted-foreground mt-2">
                  {new Date(c.created_at).toLocaleDateString(undefined, {
                    year: 'numeric', month: 'short', day: 'numeric',
                  })}
                </div>
              </Card>
            </Link>
          ))}
        </div>
      )}
    </div>
  );
}
