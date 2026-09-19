import Link from 'next/link';
import {
  Shield,
  Mail,
  MessageSquare,
  AudioLines,
  FileText,
  Link2,
  ArrowRight,
  Brain,
  GitBranch,
  Gauge,
  Eye,
  AlertTriangle,
  CheckCircle2,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';

export default function LandingPage() {
  return (
    <div className="relative min-h-screen">
      {/* Background grid */}
      <div className="absolute inset-0 grid-bg opacity-30 pointer-events-none" />
      <div className="absolute inset-0 bg-gradient-to-b from-background/50 via-background/80 to-background pointer-events-none" />

      <div className="relative">
        {/* Hero */}
        <section className="mx-auto max-w-5xl px-4 pt-16 pb-20 md:pt-24 md:pb-28 text-center">
          <div className="inline-flex items-center gap-2 rounded-full border border-primary/30 bg-primary/5 px-4 py-1.5 text-xs font-medium text-primary mb-6 animate-fade-in">
            <Shield className="h-3.5 w-3.5" />
            Multimodal Cybersecurity Intelligence Platform
          </div>

          <h1 className="text-4xl font-bold tracking-tight md:text-6xl mb-5 animate-slide-up">
            Multimodal Intelligence
            <br />
            <span className="text-primary">for the Modern Threat</span>
          </h1>

          <p className="text-base md:text-lg text-muted-foreground max-w-2xl mx-auto mb-8 animate-slide-up">
            Igris AI analyzes emails, messages, links, documents, and audio —
            then correlates evidence across artifacts to investigate coordinated
            social-engineering and digital-fraud attacks.
          </p>

          <div className="flex flex-col sm:flex-row items-center justify-center gap-3 mb-12">
            <Link href="/dashboard">
              <Button size="lg" className="gap-2">
                Launch Dashboard
                <ArrowRight className="h-4 w-4" />
              </Button>
            </Link>
            <Link href="/scanner/email">
              <Button size="lg" variant="outline" className="gap-2">
                <Mail className="h-4 w-4" />
                Try Email Scanner
              </Button>
            </Link>
          </div>

          {/* Flow */}
          <div className="flex flex-wrap items-center justify-center gap-2 text-xs text-muted-foreground">
            {['Detect', 'Analyze', 'Correlate', 'Investigate', 'Respond'].map((step, i, arr) => (
              <div key={step} className="flex items-center gap-2">
                <span className="rounded-md bg-secondary/50 px-3 py-1 font-medium">{step}</span>
                {i < arr.length - 1 && <ArrowRight className="h-3 w-3" />}
              </div>
            ))}
          </div>
        </section>

        {/* Scanner cards */}
        <section className="mx-auto max-w-6xl px-4 pb-16">
          <h2 className="text-center text-sm font-semibold uppercase tracking-wider text-muted-foreground mb-6">
            Five Analysis Modalities
          </h2>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
            {[
              { icon: Mail, label: 'Email', desc: 'Phishing, BEC, impersonation', href: '/scanner/email', color: 'text-blue-400' },
              { icon: MessageSquare, label: 'Text', desc: 'SMS, chat, social', href: '/scanner/text', color: 'text-cyan-400' },
              { icon: Link2, label: 'Link', desc: 'URL & website analysis', href: '/scanner/link', color: 'text-teal-400' },
              { icon: FileText, label: 'File', desc: 'Documents & attachments', href: '/scanner/file', color: 'text-amber-400' },
              { icon: AudioLines, label: 'Audio', desc: 'Deepfake detection', href: '/scanner/audio', color: 'text-rose-400' },
            ].map((s) => (
              <Link key={s.label} href={s.href}>
                <Card className="p-4 h-full transition-all hover:border-primary/30 hover:bg-primary/5 cursor-pointer group">
                  <s.icon className={`h-7 w-7 ${s.color} mb-3`} />
                  <div className="text-sm font-semibold">{s.label}</div>
                  <div className="text-xs text-muted-foreground mt-0.5">{s.desc}</div>
                  <div className="flex items-center gap-1 mt-3 text-xs text-primary opacity-0 group-hover:opacity-100 transition-opacity">
                    Scan now <ArrowRight className="h-3 w-3" />
                  </div>
                </Card>
              </Link>
            ))}
          </div>
        </section>

        {/* Correlation section */}
        <section className="mx-auto max-w-4xl px-4 pb-16">
          <Card className="p-6 md:p-8 border-primary/20 bg-primary/[0.02]">
            <div className="flex items-center gap-2 mb-4">
              <GitBranch className="h-5 w-5 text-primary" />
              <h2 className="text-lg font-bold">Multimodal Threat Correlation</h2>
            </div>
            <p className="text-sm text-muted-foreground mb-6">
              Igris doesn't just detect isolated threats. It connects multiple signals
              to investigate the attack as a whole — correlating emails, links, documents,
              and audio into a unified incident picture.
            </p>

            <div className="space-y-3">
              {[
                { icon: Mail, text: 'Executive impersonation email with urgent payment request', color: 'text-blue-400' },
                { icon: Link2, text: 'Suspicious payment URL linked in the email', color: 'text-teal-400' },
                { icon: AudioLines, text: 'Voice message imitating the executive', color: 'text-rose-400' },
                { icon: FileText, text: 'Fake invoice with matching payment details', color: 'text-amber-400' },
              ].map((item, i) => (
                <div key={i} className="flex items-center gap-3">
                  <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-secondary/50 shrink-0">
                    <item.icon className={`h-4 w-4 ${item.color}`} />
                  </div>
                  <span className="text-sm text-foreground/80">{item.text}</span>
                  {i < 3 && <ArrowRight className="h-3 w-3 text-muted-foreground/50 ml-auto rotate-90" />}
                </div>
              ))}
              <div className="flex items-center gap-3 pt-2 border-t border-border">
                <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-destructive/10 shrink-0">
                  <AlertTriangle className="h-4 w-4 text-destructive" />
                </div>
                <span className="text-sm font-medium">
                  Correlated: Potential coordinated social-engineering incident
                </span>
                <Badge variant="destructive" className="ml-auto text-[10px]">CRITICAL</Badge>
              </div>
            </div>
          </Card>
        </section>

        {/* Features */}
        <section className="mx-auto max-w-5xl px-4 pb-16">
          <div className="grid gap-6 md:grid-cols-3">
            {[
              {
                icon: Brain,
                title: 'Real AI Reasoning',
                desc: 'LLM analysis interprets evidence — never fabricates it. Deterministic checks complement AI reasoning.',
              },
              {
                icon: Gauge,
                title: 'Transparent Risk Scoring',
                desc: 'Every factor contributes points to a 0–100 score. You see exactly why the risk is what it is.',
              },
              {
                icon: Eye,
                title: 'Explainable Results',
                desc: 'Verdict, evidence, confidence, limitations, and recommended actions — no black boxes.',
              },
            ].map((f) => (
              <div key={f.title} className="text-center">
                <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-lg bg-primary/10 border border-primary/20">
                  <f.icon className="h-5 w-5 text-primary" />
                </div>
                <h3 className="text-sm font-semibold mb-1">{f.title}</h3>
                <p className="text-xs text-muted-foreground">{f.desc}</p>
              </div>
            ))}
          </div>
        </section>

        {/* AI Disclosure */}
        <section className="mx-auto max-w-3xl px-4 pb-20">
          <Card className="p-5 border-border/40 bg-muted/20">
            <div className="flex items-start gap-3">
              <CheckCircle2 className="h-4 w-4 text-success shrink-0 mt-0.5" />
              <p className="text-xs text-muted-foreground leading-relaxed">
                <span className="font-medium text-foreground/80">AI Disclosure:</span>{' '}
                Igris AI uses an LLM through an AI Gateway for analysis and reasoning.
                Deterministic technical checks complement LLM interpretation. External
                threat-intelligence providers are only used when configured. The system
                does not claim evidence it does not have.
              </p>
            </div>
          </Card>
        </section>

        {/* CTA */}
        <section className="mx-auto max-w-3xl px-4 pb-20 text-center">
          <h2 className="text-2xl font-bold mb-3">Start investigating threats</h2>
          <p className="text-sm text-muted-foreground mb-6">
            Launch the dashboard and run your first scan in seconds.
          </p>
          <Link href="/dashboard">
            <Button size="lg" className="gap-2">
              Open Igris AI
              <ArrowRight className="h-4 w-4" />
            </Button>
          </Link>
        </section>
      </div>
    </div>
  );
}
