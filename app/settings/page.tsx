'use client';

import { Settings, Shield, Brain, Database, AlertCircle, CheckCircle2 } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';

export default function SettingsPage() {
  return (
    <div>
      <PageHeader
        title="Settings"
        description="System configuration and status"
        icon={<Settings className="h-5 w-5" />}
      />

      <div className="space-y-6 max-w-3xl">
        {/* AI / LLM */}
        <Card className="p-5">
          <div className="flex items-center gap-2 mb-4">
            <Brain className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">AI Engine</h3>
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">LLM Provider</span>
              <Badge variant="default" className="gap-1 text-[10px]">
                <CheckCircle2 className="h-3 w-3" /> AI Gateway (Anthropic)
              </Badge>
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">Model</span>
              <span className="font-mono text-xs">claude-sonnet-4</span>
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">Server-side secrets</span>
              <Badge variant="default" className="gap-1 text-[10px]">
                <CheckCircle2 className="h-3 w-3" /> API keys never exposed to client
              </Badge>
            </div>
          </div>
        </Card>

        {/* Database */}
        <Card className="p-5">
          <div className="flex items-center gap-2 mb-4">
            <Database className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">Persistence</h3>
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">Database</span>
              <Badge variant="default" className="gap-1 text-[10px]">
                <CheckCircle2 className="h-3 w-3" /> Supabase (PostgreSQL)
              </Badge>
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">Row Level Security</span>
              <Badge variant="default" className="gap-1 text-[10px]">
                <CheckCircle2 className="h-3 w-3" /> Enabled on all tables
              </Badge>
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">Data retention</span>
              <span className="text-xs">Metadata + indicators persisted; raw files not stored</span>
            </div>
          </div>
        </Card>

        {/* Threat Intelligence */}
        <Card className="p-5">
          <div className="flex items-center gap-2 mb-4">
            <Shield className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">Threat Intelligence</h3>
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">External provider</span>
              <Badge variant="outline" className="gap-1 text-[10px] text-muted-foreground">
                <AlertCircle className="h-3 w-3" /> Not configured
              </Badge>
            </div>
            <p className="text-xs text-muted-foreground">
              No external threat-intelligence provider is configured. URL/domain reputation,
              IP reputation, and malware databases are unavailable. Analysis relies on
              deterministic heuristics and LLM reasoning only.
            </p>
          </div>
        </Card>

        {/* Upload Security */}
        <Card className="p-5">
          <div className="flex items-center gap-2 mb-4">
            <Shield className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">Upload Security</h3>
          </div>
          <div className="space-y-3">
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">File size limit</span>
              <span className="text-xs">10 MB (documents) · 25 MB (audio)</span>
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">MIME validation</span>
              <Badge variant="default" className="gap-1 text-[10px]">
                <CheckCircle2 className="h-3 w-3" /> Strict allowlist
              </Badge>
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">File execution</span>
              <Badge variant="default" className="gap-1 text-[10px]">
                <CheckCircle2 className="h-3 w-3" /> Never executed
              </Badge>
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">Static analysis only</span>
              <Badge variant="default" className="gap-1 text-[10px]">
                <CheckCircle2 className="h-3 w-3" /> No sandbox execution
              </Badge>
            </div>
          </div>
        </Card>

        {/* AI Disclosure */}
        <Card className="p-5 border-border/40 bg-muted/20">
          <div className="flex items-center gap-2 mb-3">
            <Brain className="h-4 w-4 text-primary" />
            <h3 className="text-sm font-semibold uppercase tracking-wider">AI Disclosure</h3>
          </div>
          <div className="text-xs text-muted-foreground space-y-2">
            <p>
              Igris AI uses a Large Language Model through an AI Gateway for analysis and reasoning.
              The LLM interprets evidence provided by deterministic technical scanners — it does not
              fabricate technical evidence.
            </p>
            <p>
              AI-assisted development tools were used during implementation. The developer understands
              the generated code and can explain the architecture.
            </p>
            <p>
              External threat-intelligence providers are only used when configured. The system does not
              claim evidence it does not have — if a service is unavailable, it says so explicitly.
            </p>
          </div>
        </Card>
      </div>
    </div>
  );
}
