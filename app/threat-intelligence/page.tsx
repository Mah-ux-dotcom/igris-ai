'use client';

import { Globe, AlertCircle, CheckCircle2, XCircle } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';

export default function ThreatIntelligencePage() {
  const providers = [
    { name: 'URL Reputation', configured: false, desc: 'Domain and URL reputation lookups' },
    { name: 'IP Reputation', configured: false, desc: 'IP address threat scoring' },
    { name: 'Malware Intelligence', configured: false, desc: 'Known malware hash and signature database' },
    { name: 'Phishing Intelligence', configured: false, desc: 'Known phishing URLs and campaigns' },
    { name: 'Threat Actor Database', configured: false, desc: 'Known threat actor TTPs and indicators' },
    { name: 'IOC Feed', configured: false, desc: 'Indicators of compromise feed' },
  ];

  return (
    <div>
      <PageHeader
        title="Threat Intelligence"
        description="External reputation and threat-intelligence provider configuration"
        icon={<Globe className="h-5 w-5" />}
      />

      <Card className="p-6 mb-6 border-warning/20 bg-warning/5">
        <div className="flex items-start gap-3">
          <AlertCircle className="h-5 w-5 text-warning shrink-0 mt-0.5" />
          <div>
            <h3 className="text-sm font-semibold mb-1">Threat intelligence provider not configured</h3>
            <p className="text-xs text-muted-foreground">
              No external threat-intelligence provider is currently configured. Igris AI performs
              analysis using deterministic heuristics and LLM reasoning only. Domain reputation,
              IP reputation, malware databases, and known-phishing feeds are unavailable.
              <br /><br />
              To enable threat intelligence, configure an external provider API key in the
              environment settings. Igris will never fabricate threat-intelligence results —
              if a provider is unavailable, it says so explicitly.
            </p>
          </div>
        </div>
      </Card>

      <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {providers.map((p) => (
          <Card key={p.name} className="p-4">
            <div className="flex items-center justify-between mb-2">
              <Globe className="h-5 w-5 text-muted-foreground" />
              {p.configured ? (
                <Badge variant="default" className="gap-1 text-[10px]">
                  <CheckCircle2 className="h-3 w-3" /> Active
                </Badge>
              ) : (
                <Badge variant="outline" className="gap-1 text-[10px] text-muted-foreground">
                  <XCircle className="h-3 w-3" /> Unavailable
                </Badge>
              )}
            </div>
            <h3 className="text-sm font-semibold">{p.name}</h3>
            <p className="text-xs text-muted-foreground mt-1">{p.desc}</p>
          </Card>
        ))}
      </div>

      <Card className="p-5 mt-6 border-border/40">
        <h3 className="text-sm font-semibold uppercase tracking-wider mb-3">
          Supported Architecture
        </h3>
        <div className="text-xs text-muted-foreground space-y-2">
          <p>
            Igris AI's threat-intelligence architecture supports integration with external
            providers for the following capabilities:
          </p>
          <ul className="space-y-1 ml-4">
            <li>• URL and domain reputation scoring</li>
            <li>• IP address geolocation and threat classification</li>
            <li>• Malware hash lookup and signature matching</li>
            <li>• Known phishing URL and campaign databases</li>
            <li>• Threat actor TTPs (Tactics, Techniques, Procedures)</li>
            <li>• Indicators of Compromise (IOC) feeds</li>
            <li>• CVE and vulnerability intelligence</li>
          </ul>
          <p className="mt-3">
            When a provider is configured, scan results will include external reputation data
            alongside Igris's deterministic analysis and LLM reasoning.
          </p>
        </div>
      </Card>
    </div>
  );
}
