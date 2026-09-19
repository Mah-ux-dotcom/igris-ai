'use client';

import { useState, useEffect } from 'react';
import { useSearchParams } from 'next/navigation';
import { Mail, Send, AlertCircle } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { ScanResultDisplay } from '@/components/shared/scan-result-display';
import { DemoScenarioButton } from '@/components/shared/demo-scenario-button';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Card } from '@/components/ui/card';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { ScanResult, ScanRow } from '@/lib/types';
import { DemoScenario } from '@/lib/demo-scenarios';
import { toast } from 'sonner';

export default function EmailScannerPage() {
  const searchParams = useSearchParams();
  const existingScanId = searchParams.get('scan');

  const [sender, setSender] = useState('');
  const [replyTo, setReplyTo] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [existingScan, setExistingScan] = useState<ScanRow | null>(null);

  useEffect(() => {
    if (existingScanId) {
      fetch(`/api/scans/${existingScanId}`)
        .then((r) => r.json())
        .then((data) => {
          if (data.scan) {
            setExistingScan(data.scan);
            const raw = data.scan.raw_input || {};
            setSender(raw.sender || '');
            setReplyTo(raw.replyTo || '');
            setSubject(raw.subject || '');
            setBody(raw.body || '');
          }
        })
        .catch(() => {});
    }
  }, [existingScanId]);

  const handleSubmit = async () => {
    if (!sender || !subject || !body) {
      setError('Sender, subject, and body are required.');
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const res = await fetch('/api/scan/email', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ sender, replyTo, subject, body }),
      });

      const data = await res.json();

      if (!res.ok) {
        throw new Error(data.error || 'Analysis failed');
      }

      setResult(data);
      toast.success('Email analysis complete');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setError(msg);
      toast.error('Analysis failed: ' + msg);
    } finally {
      setLoading(false);
    }
  };

  const loadDemo = (scenario: DemoScenario) => {
    setSender(scenario.data.sender as string || '');
    setReplyTo(scenario.data.replyTo as string || '');
    setSubject(scenario.data.subject as string || '');
    setBody(scenario.data.body as string || '');
    setResult(null);
    setError(null);
    toast.info(`Loaded demo: ${scenario.name}`);
  };

  const currentResult = result || (existingScan ? {
    scanType: 'email' as const,
    verdict: (existingScan.verdict as ScanResult['verdict']) || 'INCONCLUSIVE',
    verdictLabel: existingScan.verdict || 'Inconclusive',
    riskScore: existingScan.risk_score,
    riskBand: existingScan.risk_band as ScanResult['riskBand'],
    threatCategory: existingScan.threat_category || '',
    confidence: existingScan.confidence,
    severity: existingScan.severity as ScanResult['severity'],
    evidence: existingScan.evidence || [],
    indicators: existingScan.indicators || [],
    explanation: existingScan.explanation || '',
    recommendedActions: existingScan.recommended_actions || [],
    limitations: existingScan.limitations || [],
    llmReasoning: existingScan.llm_reasoning || undefined,
    metadata: existingScan.metadata || {},
    analysisStartedAt: existingScan.created_at,
    analysisCompletedAt: existingScan.created_at,
  } : null);

  return (
    <div>
      <PageHeader
        title="Email Scanner"
        description="Analyze emails for phishing, BEC, impersonation, and social engineering"
        icon={<Mail className="h-5 w-5" />}
        action={<DemoScenarioButton scanType="email" onLoad={loadDemo} />}
      />

      <div className="grid gap-6 lg:grid-cols-2">
        {/* Input form */}
        <div className="space-y-4">
          <Card className="p-5 space-y-4">
            <div className="space-y-2">
              <Label htmlFor="sender">Sender (From)</Label>
              <Input
                id="sender"
                type="email"
                placeholder="name@domain.com"
                value={sender}
                onChange={(e) => setSender(e.target.value)}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="replyTo">
                Reply-To <span className="text-muted-foreground text-xs">(optional)</span>
              </Label>
              <Input
                id="replyTo"
                type="email"
                placeholder="reply-to@domain.com"
                value={replyTo}
                onChange={(e) => setReplyTo(e.target.value)}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="subject">Subject</Label>
              <Input
                id="subject"
                placeholder="Email subject line"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="body">Email Body</Label>
              <Textarea
                id="body"
                placeholder="Paste the full email content here..."
                value={body}
                onChange={(e) => setBody(e.target.value)}
                rows={10}
                className="resize-y font-mono text-sm"
              />
            </div>

            {error && (
              <Alert variant="destructive">
                <AlertCircle className="h-4 w-4" />
                <AlertTitle>Error</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}

            <Button
              onClick={handleSubmit}
              disabled={loading || !sender || !subject || !body}
              className="w-full gap-2"
            >
              {loading ? (
                <LoadingSpinner label="Analyzing..." />
              ) : (
                <>
                  <Send className="h-4 w-4" />
                  Analyze Email
                </>
              )}
            </Button>
          </Card>

          <div className="text-xs text-muted-foreground px-1">
            Analysis combines deterministic signal extraction with LLM reasoning. Results are persisted to the database.
          </div>
        </div>

        {/* Results */}
        <div>
          {loading && !currentResult ? (
            <Card className="p-8">
              <LoadingSpinner label="Running deterministic analysis and LLM reasoning..." className="py-12" />
            </Card>
          ) : currentResult ? (
            <div className="space-y-3">
              {existingScan && !result && (
                <Badge variant="outline" className="text-[10px]">
                  Viewing saved scan
                </Badge>
              )}
              <ScanResultDisplay result={currentResult} scanId={existingScanId || undefined} />
            </div>
          ) : (
            <Card className="p-8">
              <div className="text-center text-sm text-muted-foreground py-12">
                <Mail className="h-8 w-8 mx-auto mb-3 opacity-40" />
                Submit an email to see the analysis results here.
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
