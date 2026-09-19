'use client';

import { useState, useEffect } from 'react';
import { useParams, useRouter } from 'next/navigation';
import Link from 'next/link';
import {
  FolderCog,
  AlertTriangle,
  GitBranch,
  Clock,
  Plus,
  StickyNote,
  Mail,
  MessageSquare,
  AudioLines,
  FileText,
  Link2,
  ScanLine,
  Brain,
  Shield,
  ArrowRight,
  Trash2,
} from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { RiskBadge } from '@/components/shared/risk-badge';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { EmptyState } from '@/components/shared/empty-state';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import { ScanRow, CaseRow, CorrelationFactor } from '@/lib/types';
import { toast } from 'sonner';
import { cn } from '@/lib/utils';

const scanTypeIcons: Record<string, React.ComponentType<{ className?: string }>> = {
  email: Mail,
  text: MessageSquare,
  audio: AudioLines,
  file: FileText,
  link: Link2,
};

interface CaseDetail {
  case: CaseRow;
  artifacts: Array<{
    id: string;
    case_id: string;
    scan_id: string;
    relationship_note: string | null;
    created_at: string;
    scan: ScanRow;
  }>;
  notes: Array<{
    id: string;
    case_id: string;
    note: string;
    author: string;
    created_at: string;
  }>;
  timeline: Array<{
    id: string;
    case_id: string;
    scan_id: string | null;
    event_type: string;
    title: string;
    description: string | null;
    severity: string | null;
    created_at: string;
  }>;
}

export default function CaseDetailPage() {
  const params = useParams();
  const router = useRouter();
  const caseId = params.id as string;

  const [data, setData] = useState<CaseDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [correlating, setCorrelating] = useState(false);
  const [correlationResult, setCorrelationResult] = useState<{
    isCoordinated: boolean;
    confidence: number;
    correlationSummary: string;
    correlatedRiskScore: number;
    factors: CorrelationFactor[];
    relationships: Array<{ from: string; to: string; label: string; strength: string }>;
    recommendedActions: Array<{ action: string; type: string; detail: string }>;
    llmInterpretation?: string;
  } | null>(null);
  const [newNote, setNewNote] = useState('');
  const [addScanDialog, setAddScanDialog] = useState(false);
  const [availableScans, setAvailableScans] = useState<ScanRow[]>([]);
  const [selectedScanId, setSelectedScanId] = useState('');
  const [relationshipNote, setRelationshipNote] = useState('');

  const fetchData = () => {
    fetch(`/api/cases/${caseId}`)
      .then((r) => r.json())
      .then(setData)
      .catch((e) => toast.error('Failed to load case: ' + e.message))
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    fetchData();
  }, [caseId]);

  const handleStatusChange = async (status: string) => {
    const res = await fetch(`/api/cases/${caseId}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ status }),
    });
    if (res.ok) {
      toast.success(`Status updated to ${status}`);
      fetchData();
    }
  };

  const handleCorrelate = async () => {
    setCorrelating(true);
    try {
      const res = await fetch(`/api/cases/${caseId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action: 'correlate' }),
      });
      const result = await res.json();
      if (!res.ok) throw new Error(result.error || 'Correlation failed');
      setCorrelationResult(result);
      toast.success(result.isCoordinated ? 'Coordinated incident detected!' : 'Correlation analysis complete');
      fetchData();
    } catch (e) {
      toast.error('Correlation failed: ' + (e instanceof Error ? e.message : ''));
    } finally {
      setCorrelating(false);
    }
  };

  const handleAddNote = async () => {
    if (!newNote.trim()) return;
    const res = await fetch(`/api/cases/${caseId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'add_note', note: newNote }),
    });
    if (res.ok) {
      toast.success('Note added');
      setNewNote('');
      fetchData();
    }
  };

  const handleAddArtifact = async () => {
    if (!selectedScanId) return;
    const res = await fetch(`/api/cases/${caseId}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'add_artifact',
        scanId: selectedScanId,
        relationshipNote,
      }),
    });
    if (res.ok) {
      toast.success('Artifact added to case');
      setAddScanDialog(false);
      setSelectedScanId('');
      setRelationshipNote('');
      fetchData();
    }
  };

  const loadAvailableScans = async () => {
    const res = await fetch('/api/scans');
    const data = await res.json();
    const existingIds = new Set(artifacts.map((a) => a.scan_id));
    setAvailableScans((data.scans || []).filter((s: ScanRow) => !existingIds.has(s.id)));
  };

  if (loading) {
    return (
      <div>
        <PageHeader title="Case" icon={<FolderCog className="h-5 w-5" />} />
        <LoadingSpinner label="Loading case..." className="py-20" />
      </div>
    );
  }

  if (!data || !data.case) {
    return (
      <div>
        <PageHeader title="Case" icon={<FolderCog className="h-5 w-5" />} />
        <EmptyState
          icon={<AlertTriangle className="h-6 w-6" />}
          title="Case not found"
          description="This case may have been deleted."
        />
      </div>
    );
  }

  const { case: caseData, artifacts, notes, timeline } = data;
  const correlation = correlationResult || {
    isCoordinated: caseData.correlation_summary?.includes('coordinated') ?? false,
    confidence: 0,
    correlationSummary: caseData.correlation_summary || '',
    correlatedRiskScore: caseData.correlated_risk_score,
    factors: caseData.correlation_factors || [],
    relationships: [],
    recommendedActions: [],
    llmInterpretation: undefined,
  };

  return (
    <div>
      <PageHeader
        title={caseData.title}
        description={caseData.description || undefined}
        icon={<FolderCog className="h-5 w-5" />}
        action={
          <div className="flex items-center gap-2">
            <Select value={caseData.status} onValueChange={handleStatusChange}>
              <SelectTrigger className="w-36">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="open">Open</SelectItem>
                <SelectItem value="investigating">Investigating</SelectItem>
                <SelectItem value="contained">Contained</SelectItem>
                <SelectItem value="resolved">Resolved</SelectItem>
              </SelectContent>
            </Select>
          </div>
        }
      />

      <div className="flex items-center gap-2 mb-6">
        <Badge variant="outline" className="font-mono text-xs">{caseData.case_number}</Badge>
        <Badge variant="secondary" className="capitalize text-xs">{caseData.severity}</Badge>
        {correlation.correlatedRiskScore > 0 && (
          <RiskBadge
            score={correlation.correlatedRiskScore}
            band={
              correlation.correlatedRiskScore >= 75 ? 'critical' :
              correlation.correlatedRiskScore >= 50 ? 'high' :
              correlation.correlatedRiskScore >= 25 ? 'moderate' : 'low'
            }
          />
        )}
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        {/* Left: Artifacts + Correlation */}
        <div className="lg:col-span-2 space-y-6">
          {/* Artifacts */}
          <Card className="p-5">
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-sm font-semibold uppercase tracking-wider flex items-center gap-2">
                <ScanLine className="h-4 w-4 text-primary" />
                Artifacts ({artifacts.length})
              </h3>
              <Dialog open={addScanDialog} onOpenChange={(open) => {
                setAddScanDialog(open);
                if (open) loadAvailableScans();
              }}>
                <DialogTrigger asChild>
                  <Button size="sm" variant="outline" className="gap-1.5">
                    <Plus className="h-3.5 w-3.5" />
                    Add Artifact
                  </Button>
                </DialogTrigger>
                <DialogContent>
                  <DialogHeader>
                    <DialogTitle>Add Scan to Case</DialogTitle>
                  </DialogHeader>
                  <div className="space-y-4">
                    <div className="space-y-2">
                      <Label>Select Scan</Label>
                      <Select value={selectedScanId} onValueChange={setSelectedScanId}>
                        <SelectTrigger>
                          <SelectValue placeholder="Choose a scan result..." />
                        </SelectTrigger>
                        <SelectContent>
                          {availableScans.length === 0 ? (
                            <SelectItem value="_none" disabled>No available scans</SelectItem>
                          ) : (
                            availableScans.map((s) => (
                              <SelectItem key={s.id} value={s.id}>
                                [{s.scan_type}] {s.input_summary?.slice(0, 40)} · Risk: {s.risk_score}
                              </SelectItem>
                            ))
                          )}
                        </SelectContent>
                      </Select>
                    </div>
                    <div className="space-y-2">
                      <Label>Relationship Note (optional)</Label>
                      <Input
                        placeholder="e.g., Shares same payment URL"
                        value={relationshipNote}
                        onChange={(e) => setRelationshipNote(e.target.value)}
                      />
                    </div>
                    <Button onClick={handleAddArtifact} disabled={!selectedScanId} className="w-full">
                      Add to Case
                    </Button>
                  </div>
                </DialogContent>
              </Dialog>
            </div>

            {artifacts.length === 0 ? (
              <EmptyState
                icon={<ScanLine className="h-6 w-6" />}
                title="No artifacts yet"
                description="Add scan results to this case to start correlating threats."
              />
            ) : (
              <div className="space-y-2">
                {artifacts.map((a) => {
                  const Icon = scanTypeIcons[a.scan?.scan_type] || ScanLine;
                  return (
                    <Link
                      key={a.id}
                      href={`/scanner/${a.scan?.scan_type}?scan=${a.scan_id}`}
                      className="flex items-center gap-3 rounded-md p-3 bg-secondary/30 hover:bg-secondary/50 transition-colors group"
                    >
                      <div className="flex h-8 w-8 items-center justify-center rounded-md bg-primary/10 shrink-0">
                        <Icon className="h-4 w-4 text-primary" />
                      </div>
                      <div className="flex-1 min-w-0">
                        <div className="text-sm font-medium truncate">
                          {a.scan?.input_summary || a.scan?.scan_type}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {a.scan?.threat_category?.replace(/_/g, ' ')}
                          {a.relationship_note && ` · ${a.relationship_note}`}
                        </div>
                      </div>
                      {a.scan && (
                        <RiskBadge score={a.scan.risk_score} band={(a.scan.risk_band || 'low') as string} size="sm" />
                      )}
                      <ArrowRight className="h-3 w-3 text-muted-foreground opacity-0 group-hover:opacity-100" />
                    </Link>
                  );
                })}
              </div>
            )}
          </Card>

          {/* Correlation Analysis */}
          {artifacts.length >= 2 && (
            <Card className="p-5">
              <div className="flex items-center justify-between mb-4">
                <h3 className="text-sm font-semibold uppercase tracking-wider flex items-center gap-2">
                  <GitBranch className="h-4 w-4 text-primary" />
                  Threat Correlation
                </h3>
                <Button
                  size="sm"
                  onClick={handleCorrelate}
                  disabled={correlating}
                  className="gap-2"
                >
                  {correlating ? <LoadingSpinner label="Correlating..." /> : (
                    <>
                      <GitBranch className="h-3.5 w-3.5" />
                      Run Correlation
                    </>
                  )}
                </Button>
              </div>

              {correlation.correlationSummary ? (
                <div className="space-y-4">
                  {correlation.isCoordinated && (
                    <div className="flex items-center gap-2 rounded-md bg-destructive/10 border border-destructive/30 p-3">
                      <AlertTriangle className="h-4 w-4 text-destructive" />
                      <span className="text-sm font-medium text-destructive">
                        Potential coordinated incident detected
                      </span>
                    </div>
                  )}

                  {correlation.llmInterpretation && (
                    <div className="rounded-md bg-primary/5 border border-primary/20 p-4">
                      <div className="flex items-center gap-2 mb-2">
                        <Brain className="h-4 w-4 text-primary" />
                        <span className="text-xs font-semibold uppercase tracking-wider">AI Interpretation</span>
                      </div>
                      <div className="text-sm leading-relaxed whitespace-pre-wrap">
                        {correlation.llmInterpretation}
                      </div>
                    </div>
                  )}

                  {!correlation.llmInterpretation && correlation.correlationSummary && (
                    <p className="text-sm text-foreground/80 leading-relaxed">
                      {correlation.correlationSummary}
                    </p>
                  )}

                  {/* Correlation factors */}
                  {correlation.factors.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                        Correlation Factors
                      </div>
                      {correlation.factors.map((f, i) => (
                        <div key={i} className="flex items-start gap-3 rounded-md bg-secondary/30 p-3 text-sm">
                          <div className="flex h-6 min-w-6 items-center justify-center rounded bg-primary/10 px-1.5 text-xs font-bold text-primary tabular-nums">
                            +{f.weight}
                          </div>
                          <div className="flex-1">
                            <div className="font-medium">{f.factor}</div>
                            <div className="text-xs text-muted-foreground mt-0.5">{f.detail}</div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Relationships */}
                  {correlation.relationships && correlation.relationships.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
                        Relationships
                      </div>
                      {correlation.relationships.map((r, i) => (
                        <div key={i} className="flex items-center gap-2 text-xs">
                          <Badge variant="outline" className="font-mono text-[9px]">{r.from.slice(0, 8)}</Badge>
                          <ArrowRight className="h-3 w-3 text-primary" />
                          <Badge variant="outline" className="font-mono text-[9px]">{r.to.slice(0, 8)}</Badge>
                          <span className="text-muted-foreground ml-2">{r.label}</span>
                          <Badge
                            variant={r.strength === 'strong' ? 'destructive' : r.strength === 'moderate' ? 'secondary' : 'outline'}
                            className="text-[9px] uppercase ml-auto"
                          >
                            {r.strength}
                          </Badge>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Risk escalation */}
                  {correlation.correlatedRiskScore > 0 && (
                    <div className="flex items-center gap-4 rounded-md bg-secondary/30 p-3">
                      <div className="text-xs text-muted-foreground">Correlated Risk:</div>
                      <span className="text-xl font-bold tabular-nums text-primary">
                        {correlation.correlatedRiskScore}
                      </span>
                      <span className="text-xs text-muted-foreground">/100</span>
                      <div className="ml-auto">
                        <RiskBadge
                          score={correlation.correlatedRiskScore}
                          band={
                            correlation.correlatedRiskScore >= 75 ? 'critical' :
                            correlation.correlatedRiskScore >= 50 ? 'high' :
                            correlation.correlatedRiskScore >= 25 ? 'moderate' : 'low'
                          }
                        />
                      </div>
                    </div>
                  )}

                  {/* Recommended actions from correlation */}
                  {correlation.recommendedActions && correlation.recommendedActions.length > 0 && (
                    <div className="space-y-2">
                      <div className="text-xs font-semibold uppercase tracking-wider text-muted-foreground flex items-center gap-1">
                        <Shield className="h-3 w-3" /> Recommended Response
                      </div>
                      {correlation.recommendedActions.map((a, i) => (
                        <div key={i} className="flex items-start gap-3 rounded-md bg-secondary/30 p-3 text-sm">
                          <ArrowRight className="h-4 w-4 text-primary shrink-0 mt-0.5" />
                          <div className="flex-1">
                            <div className="flex items-center gap-2">
                              <span className="font-medium">{a.action}</span>
                              <Badge
                                variant={a.type === 'simulation' ? 'destructive' : 'secondary'}
                                className="text-[9px] uppercase"
                              >
                                {a.type}
                              </Badge>
                            </div>
                            <div className="text-xs text-muted-foreground mt-0.5">{a.detail}</div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <EmptyState
                  icon={<GitBranch className="h-6 w-6" />}
                  title="Run correlation analysis"
                  description="Click 'Run Correlation' to analyze relationships between these artifacts and detect coordinated attacks."
                />
              )}
            </Card>
          )}
        </div>

        {/* Right: Timeline + Notes */}
        <div className="space-y-6">
          {/* Timeline */}
          <Card className="p-5">
            <h3 className="text-sm font-semibold uppercase tracking-wider flex items-center gap-2 mb-4">
              <Clock className="h-4 w-4 text-primary" />
              Timeline
            </h3>
            {timeline.length === 0 ? (
              <p className="text-xs text-muted-foreground">No events yet.</p>
            ) : (
              <div className="space-y-3 relative">
                <div className="absolute left-2 top-0 bottom-0 w-px bg-border" />
                {timeline.map((event) => (
                  <div key={event.id} className="relative pl-7">
                    <div className={cn(
                      'absolute left-1 top-1.5 h-2.5 w-2.5 rounded-full border-2 border-background',
                      event.severity === 'critical' ? 'bg-destructive' :
                      event.severity === 'high' ? 'bg-orange-500' :
                      event.severity === 'medium' ? 'bg-warning' :
                      event.event_type === 'case_created' ? 'bg-primary' :
                      event.event_type === 'correlation' ? 'bg-primary' :
                      'bg-muted-foreground'
                    )} />
                    <div className="text-xs font-medium">{event.title}</div>
                    {event.description && (
                      <div className="text-xs text-muted-foreground mt-0.5">{event.description}</div>
                    )}
                    <div className="text-[10px] text-muted-foreground/70 mt-0.5">
                      {new Date(event.created_at).toLocaleString(undefined, {
                        month: 'short', day: 'numeric',
                        hour: '2-digit', minute: '2-digit',
                      })}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </Card>

          {/* Notes */}
          <Card className="p-5">
            <h3 className="text-sm font-semibold uppercase tracking-wider flex items-center gap-2 mb-4">
              <StickyNote className="h-4 w-4 text-primary" />
              Analyst Notes
            </h3>
            <div className="space-y-2 mb-4">
              {notes.length === 0 ? (
                <p className="text-xs text-muted-foreground">No notes yet.</p>
              ) : (
                notes.map((n) => (
                  <div key={n.id} className="rounded-md bg-secondary/30 p-3">
                    <div className="text-sm">{n.note}</div>
                    <div className="text-[10px] text-muted-foreground mt-1">
                      {n.author} · {new Date(n.created_at).toLocaleString(undefined, {
                        month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
                      })}
                    </div>
                  </div>
                ))
              )}
            </div>
            <div className="space-y-2">
              <Textarea
                placeholder="Add a note..."
                value={newNote}
                onChange={(e) => setNewNote(e.target.value)}
                rows={3}
                className="text-sm"
              />
              <Button size="sm" onClick={handleAddNote} disabled={!newNote.trim()} className="w-full gap-2">
                <Plus className="h-3.5 w-3.5" />
                Add Note
              </Button>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
