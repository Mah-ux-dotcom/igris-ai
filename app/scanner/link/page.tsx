'use client';

import { useState, useEffect } from 'react';
import { useSearchParams } from 'next/navigation';
import { Link2, Send, AlertCircle } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { ScanResultDisplay } from '@/components/shared/scan-result-display';
import { DemoScenarioButton } from '@/components/shared/demo-scenario-button';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Card } from '@/components/ui/card';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { ScanResult } from '@/lib/types';
import { DemoScenario } from '@/lib/demo-scenarios';
import { toast } from 'sonner';

export default function LinkScannerPage() {
  const searchParams = useSearchParams();
  const existingScanId = searchParams.get('scan');

  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);

  useEffect(() => {
    if (existingScanId) {
      fetch(`/api/scans/${existingScanId}`)
        .then((r) => r.json())
        .then((data) => {
          if (data.scan) {
            const raw = data.scan.raw_input || {};
            setUrl(raw.url || '');
          }
        })
        .catch(() => {});
    }
  }, [existingScanId]);

  const handleSubmit = async () => {
    if (!url || url.trim().length < 3) {
      setError('Please enter a valid URL.');
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const res = await fetch('/api/scan/link', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });

      const data = await res.json();

      if (!res.ok) throw new Error(data.error || 'Analysis failed');

      setResult(data);
      toast.success('Link analysis complete');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setError(msg);
      toast.error('Analysis failed: ' + msg);
    } finally {
      setLoading(false);
    }
  };

  const loadDemo = (scenario: DemoScenario) => {
    setUrl(scenario.data.url as string || '');
    setResult(null);
    setError(null);
    toast.info(`Loaded demo: ${scenario.name}`);
  };

  return (
    <div>
      <PageHeader
        title="Link Scanner"
        description="Analyze URLs for phishing, credential harvesting, and brand impersonation"
        icon={<Link2 className="h-5 w-5" />}
        action={<DemoScenarioButton scanType="link" onLoad={loadDemo} />}
      />

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-4">
          <Card className="p-5 space-y-4">
            <div className="space-y-2">
              <Label htmlFor="url">URL to Analyze</Label>
              <Input
                id="url"
                type="text"
                placeholder="https://suspicious-domain.com/path"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="font-mono text-sm"
                onKeyDown={(e) => {
                  if (e.key === 'Enter') handleSubmit();
                }}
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
              disabled={loading || url.trim().length < 3}
              className="w-full gap-2"
            >
              {loading ? (
                <LoadingSpinner label="Analyzing..." />
              ) : (
                <>
                  <Send className="h-4 w-4" />
                  Analyze URL
                </>
              )}
            </Button>
          </Card>

          <Card className="p-4 border-warning/20 bg-warning/5">
            <div className="flex items-start gap-3">
              <AlertCircle className="h-4 w-4 text-warning shrink-0 mt-0.5" />
              <div className="text-xs text-muted-foreground">
                <span className="font-medium text-warning">Threat intelligence unavailable.</span>{' '}
                No external reputation provider is configured. Analysis is based on URL structure
                and heuristics only — domain reputation, IP reputation, and known-malware databases
                are not available.
              </div>
            </div>
          </Card>
        </div>

        <div>
          {loading && !result ? (
            <Card className="p-8">
              <LoadingSpinner label="Analyzing URL structure and heuristics..." className="py-12" />
            </Card>
          ) : result ? (
            <ScanResultDisplay result={result} />
          ) : (
            <Card className="p-8">
              <div className="text-center text-sm text-muted-foreground py-12">
                <Link2 className="h-8 w-8 mx-auto mb-3 opacity-40" />
                Enter a URL to see analysis results.
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
