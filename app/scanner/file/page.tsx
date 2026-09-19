'use client';

import { useState, useEffect, useRef } from 'react';
import { useSearchParams } from 'next/navigation';
import { FileText, Upload, AlertCircle, FileCheck, X } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { ScanResultDisplay } from '@/components/shared/scan-result-display';
import { LoadingSpinner } from '@/components/shared/loading-spinner';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import { ScanResult } from '@/lib/types';
import { toast } from 'sonner';

const MAX_SIZE = 10 * 1024 * 1024;

export default function FileScannerPage() {
  const searchParams = useSearchParams();
  const existingScanId = searchParams.get('scan');

  const [file, setFile] = useState<File | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (existingScanId) {
      fetch(`/api/scans/${existingScanId}`)
        .then((r) => r.json())
        .then((data) => {
          if (data.scan) {
            setResult({
              scanType: 'file',
              verdict: (data.scan.verdict as ScanResult['verdict']) || 'INCONCLUSIVE',
              verdictLabel: data.scan.verdict || 'Inconclusive',
              riskScore: data.scan.risk_score,
              riskBand: data.scan.risk_band,
              threatCategory: data.scan.threat_category || '',
              confidence: data.scan.confidence,
              severity: data.scan.severity,
              evidence: data.scan.evidence || [],
              indicators: data.scan.indicators || [],
              explanation: data.scan.explanation || '',
              recommendedActions: data.scan.recommended_actions || [],
              limitations: data.scan.limitations || [],
              llmReasoning: data.scan.llm_reasoning || undefined,
              metadata: data.scan.metadata || {},
              analysisStartedAt: data.scan.created_at,
              analysisCompletedAt: data.scan.created_at,
            });
          }
        })
        .catch(() => {});
    }
  }, [existingScanId]);

  const handleFileSelect = (e: React.ChangeEvent<HTMLInputElement>) => {
    const selected = e.target.files?.[0];
    if (!selected) return;

    if (selected.size > MAX_SIZE) {
      setError(`File too large. Maximum size is ${MAX_SIZE / (1024 * 1024)} MB.`);
      return;
    }

    const allowedExt = ['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.txt', '.csv', '.png', '.jpg', '.jpeg', '.gif', '.webp'];
    const ext = '.' + (selected.name.split('.').pop() || '').toLowerCase();
    if (!allowedExt.includes(ext)) {
      setError(`Unsupported file type: ${ext}. Supported: PDF, DOC/DOCX, XLS/XLSX, TXT/CSV, PNG/JPEG/GIF/WebP.`);
      return;
    }

    setFile(selected);
    setError(null);
    setResult(null);
  };

  const handleUpload = async () => {
    if (!file) return;

    setLoading(true);
    setError(null);
    setResult(null);

    try {
      const formData = new FormData();
      formData.append('file', file);

      const res = await fetch('/api/scan/file', {
        method: 'POST',
        body: formData,
      });

      const data = await res.json();

      if (!res.ok) throw new Error(data.error || 'Analysis failed');

      setResult(data);
      toast.success('File analysis complete');
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unknown error';
      setError(msg);
      toast.error('Analysis failed: ' + msg);
    } finally {
      setLoading(false);
    }
  };

  const formatSize = (bytes: number) => {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  };

  return (
    <div>
      <PageHeader
        title="File Drop Scanner"
        description="Upload documents for static analysis — phishing URLs, fake invoices, macro indicators"
        icon={<FileText className="h-5 w-5" />}
      />

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="space-y-4">
          <Card className="p-5 space-y-4">
            <div className="space-y-2">
              <label className="text-sm font-medium">Document File</label>
              <div
                className="border-2 border-dashed border-border rounded-lg p-8 text-center cursor-pointer hover:border-primary/40 hover:bg-primary/5 transition-all"
                onClick={() => fileInputRef.current?.click()}
                onDrop={(e) => {
                  e.preventDefault();
                  const dropped = e.dataTransfer.files[0];
                  if (dropped) {
                    const fakeEvent = { target: { files: [dropped] } } as unknown as React.ChangeEvent<HTMLInputElement>;
                    handleFileSelect(fakeEvent);
                  }
                }}
                onDragOver={(e) => e.preventDefault()}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".pdf,.doc,.docx,.xls,.xlsx,.txt,.csv,.png,.jpg,.jpeg,.gif,.webp"
                  onChange={handleFileSelect}
                  className="hidden"
                />
                {file ? (
                  <div className="flex items-center justify-center gap-3">
                    <FileCheck className="h-8 w-8 text-primary" />
                    <div className="text-left">
                      <div className="text-sm font-medium">{file.name}</div>
                      <div className="text-xs text-muted-foreground">{formatSize(file.size)}</div>
                    </div>
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        setFile(null);
                      }}
                      className="ml-2 text-muted-foreground hover:text-foreground"
                    >
                      <X className="h-4 w-4" />
                    </button>
                  </div>
                ) : (
                  <div>
                    <Upload className="h-8 w-8 mx-auto mb-3 text-muted-foreground" />
                    <div className="text-sm font-medium">Click to upload or drag & drop</div>
                    <div className="text-xs text-muted-foreground mt-1">
                      PDF, DOC/DOCX, XLS/XLSX, TXT/CSV, Images · Max {MAX_SIZE / (1024 * 1024)} MB
                    </div>
                  </div>
                )}
              </div>
            </div>

            {error && (
              <Alert variant="destructive">
                <AlertCircle className="h-4 w-4" />
                <AlertTitle>Error</AlertTitle>
                <AlertDescription>{error}</AlertDescription>
              </Alert>
            )}

            <Button
              onClick={handleUpload}
              disabled={loading || !file}
              className="w-full gap-2"
            >
              {loading ? (
                <LoadingSpinner label="Analyzing file..." />
              ) : (
                <>
                  <FileText className="h-4 w-4" />
                  Analyze File
                </>
              )}
            </Button>
          </Card>

          <Card className="p-4 border-warning/20 bg-warning/5">
            <div className="flex items-start gap-3">
              <AlertCircle className="h-4 w-4 text-warning shrink-0 mt-0.5" />
              <div className="text-xs text-muted-foreground">
                <span className="font-medium text-warning">Static analysis only.</span>{' '}
                Files are analyzed without execution — no sandbox or antivirus engine is connected.
                Text content is extracted where possible and analyzed for phishing URLs, financial
                fraud, and social-engineering patterns.
                <br /><br />
                <span className="font-medium">Security:</span> Files are validated by type and size.
                Raw file content is NOT permanently stored — only metadata, extracted indicators,
                and analysis results are persisted.
              </div>
            </div>
          </Card>
        </div>

        <div>
          {loading && !result ? (
            <Card className="p-8">
              <LoadingSpinner label="Extracting text and running static analysis..." className="py-12" />
            </Card>
          ) : result ? (
            <ScanResultDisplay result={result} />
          ) : (
            <Card className="p-8">
              <div className="text-center text-sm text-muted-foreground py-12">
                <FileText className="h-8 w-8 mx-auto mb-3 opacity-40" />
                Upload a file to see analysis results.
              </div>
            </Card>
          )}
        </div>
      </div>
    </div>
  );
}
