'use client';

import { useState, useEffect } from 'react';
import { useSearchParams } from 'next/navigation';
import { MessageSquare, Send, AlertCircle } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { ScanResultDisplay } from '@/components/shared/scan-result-display';
import { DemoScenarioButton } from '@/components/shared/demo-scenario-button';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Card } from '@/components/ui/card';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { ScanResult, ScanRow } from '@/lib/types';
import { DemoScenario } from '@/lib/demo-scenarios';
import { toast } from 'sonner';

export default function TextScannerPage() {
  const searchParams = useSearchParams();
  const existingScanId = searchParams.get('scan');

  const [text, setText] = useState('');
  const [channel, setChannel] = useState('text');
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
            setText(raw.text || '');
            setChannel(raw.channel || 'text');
          }
        })
        .catch(() => {});
    }
  }, [existingScanId]);

  const handleSubmit = async () => {
    if (!text || text.trim().length < 5) {
      setError('Please enter at least 5 characters of text.');
      return;
    }

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const res = await fetch('/api/scan/text', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text, channel }),
      });

      const data = await res.json();

      if (!res.ok) throw new Error(data.error || 'Analysis failed');

      setResult(data);
      toast.success('Text analysis complete');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setError(msg);
      toast.error('Analysis failed: ' + msg);
    } finally {
      setLoading(false);
    }
  };

  const loadDemo = (scenario: DemoScenario) => {
    setText(scenario.data.text as string || '');
    setChannel(scenario.data.channel as string || 'text');
    setResult(null);
    setError(null);
    toast.info(`Loaded demo: ${scenario.name}`);
  };

  const currentResult = result || (existingScanId ? null : null);

  return (
    <div>
      <PageHeader
        title="Text / Message Scanner"
        description="Analyze SMS, chat, social media, and messaging app content"
        icon={<MessageSquare className="h-5 w-5" />}
        action={<DemoScenarioButton scanType="text" onLoad={loadDemo} />}
      />

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-4">
          <Card className="p-5 space-y-4">
            <div className="space-y-2">
              <Label htmlFor="channel">Channel Type</Label>
              <Select value={channel} onValueChange={setChannel}>
                <SelectTrigger id="channel">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="text">General Text</SelectItem>
                  <SelectItem value="sms">SMS</SelectItem>
                  <SelectItem value="whatsapp">WhatsApp</SelectItem>
                  <SelectItem value="slack">Slack</SelectItem>
                  <SelectItem value="teams">Microsoft Teams</SelectItem>
                  <SelectItem value="social">Social Media DM</SelectItem>
                  <SelectItem value="email">Email Body</SelectItem>
                </SelectContent>
              </Select>
            </div>

            <div className="space-y-2">
              <Label htmlFor="text">Message Content</Label>
              <Textarea
                id="text"
                placeholder="Paste the message content here..."
                value={text}
                onChange={(e) => setText(e.target.value)}
                rows={12}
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
              disabled={loading || text.trim().length < 5}
              className="w-full gap-2"
            >
              {loading ? (
                <LoadingSpinner label="Analyzing..." />
              ) : (
                <>
                  <Send className="h-4 w-4" />
                  Analyze Message
                </>
              )}
            </Button>
          </Card>
        </div>

        <div>
          {loading && !currentResult ? (
            <Card className="p-8">
              <LoadingSpinner label="Running analysis..." className="py-12" />
            </Card>
          ) : currentResult ? (
            <ScanResultDisplay result={currentResult} />
          ) : (
            <Card className="p-8">
              <div className="text-center text-sm text-muted-foreground py-12">
                <MessageSquare className="h-8 w-8 mx-auto mb-3 opacity-40" />
                Submit a message to see analysis results.
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
