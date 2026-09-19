import Link from 'next/link';
import { ScanLine, Mail, MessageSquare, AudioLines, FileText, Link2, ArrowRight } from 'lucide-react';
import { PageHeader } from '@/components/shared/page-header';
import { Card } from '@/components/ui/card';

export default function ScannerHubPage() {
  const scanners = [
    { icon: Mail, label: 'Email Scanner', desc: 'Phishing, BEC, executive impersonation, vendor fraud', href: '/scanner/email', color: 'text-blue-400' },
    { icon: MessageSquare, label: 'Text Scanner', desc: 'SMS, chat, WhatsApp, Slack, Teams, social media', href: '/scanner/text', color: 'text-cyan-400' },
    { icon: Link2, label: 'Link Scanner', desc: 'URL analysis, brand impersonation, credential harvesting', href: '/scanner/link', color: 'text-teal-400' },
    { icon: FileText, label: 'File Drop', desc: 'PDF, DOC, XLS — phishing URLs, fake invoices, macros', href: '/scanner/file', color: 'text-amber-400' },
    { icon: AudioLines, label: 'Audio / Deepfake', desc: 'Synthetic voice and manipulation assessment', href: '/scanner/audio', color: 'text-rose-400' },
  ];

  return (
    <div>
      <PageHeader
        title="Scanner"
        description="Choose an artifact type to analyze"
        icon={<ScanLine className="h-5 w-5" />}
      />
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {scanners.map((s) => (
          <Link key={s.href} href={s.href}>
            <Card className="p-5 h-full transition-all hover:border-primary/30 hover:bg-primary/5 cursor-pointer group">
              <s.icon className={`h-8 w-8 ${s.color} mb-3`} />
              <h3 className="text-sm font-semibold">{s.label}</h3>
              <p className="text-xs text-muted-foreground mt-1">{s.desc}</p>
              <div className="flex items-center gap-1 mt-3 text-xs text-primary opacity-0 group-hover:opacity-100 transition-opacity">
                Open scanner <ArrowRight className="h-3 w-3" />
              </div>
            </Card>
          </Link>
        ))}
      </div>
    </div>
  );
}
