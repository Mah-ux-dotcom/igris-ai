'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useState } from 'react';
import {
  LayoutDashboard,
  Mail,
  MessageSquare,
  AudioLines,
  FileText,
  Link2,
  Search,
  FolderCog,
  AlertTriangle,
  Globe,
  Shield,
  BarChart3,
  Settings,
  ChevronDown,
  ChevronRight,
  ScanLine,
  Menu,
  X,
} from 'lucide-react';
import { cn } from '@/lib/utils';

const navItems = [
  { href: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
  {
    label: 'Scanner',
    icon: ScanLine,
    children: [
      { href: '/scanner/email', label: 'Email', icon: Mail },
      { href: '/scanner/text', label: 'Text / Message', icon: MessageSquare },
      { href: '/scanner/audio', label: 'Audio / Deepfake', icon: AudioLines },
      { href: '/scanner/file', label: 'File Drop', icon: FileText },
      { href: '/scanner/link', label: 'Link Scan', icon: Link2 },
    ],
  },
  { href: '/cases', label: 'Cases', icon: FolderCog },
  { href: '/incidents', label: 'Incidents', icon: AlertTriangle },
  { href: '/threat-intelligence', label: 'Threat Intel', icon: Globe },
  { href: '/response', label: 'Response Center', icon: Shield },
  { href: '/analytics', label: 'Analytics', icon: BarChart3 },
  { href: '/settings', label: 'Settings', icon: Settings },
];

export function Sidebar() {
  const pathname = usePathname();
  const [scannerOpen, setScannerOpen] = useState(
    pathname?.startsWith('/scanner') ?? false,
  );
  const [mobileOpen, setMobileOpen] = useState(false);

  const isActive = (href: string) => {
    if (href === '/dashboard') return pathname === '/dashboard' || pathname === '/';
    return pathname?.startsWith(href);
  };

  const sidebarContent = (
    <div className="flex h-full flex-col">
      {/* Logo */}
      <div className="flex items-center gap-2.5 px-5 py-5 border-b border-border">
        <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-primary/10 border border-primary/30">
          <Shield className="h-5 w-5 text-primary" />
        </div>
        <div>
          <div className="text-sm font-bold tracking-tight">Igris AI</div>
          <div className="text-[10px] text-muted-foreground uppercase tracking-wider">
            Threat Intelligence
          </div>
        </div>
        <button
          className="ml-auto lg:hidden text-muted-foreground"
          onClick={() => setMobileOpen(false)}
        >
          <X className="h-5 w-5" />
        </button>
      </div>

      {/* Nav */}
      <nav className="flex-1 overflow-y-auto scrollbar-thin px-3 py-4 space-y-0.5">
        {navItems.map((item) => {
          if ('children' in item) {
            return (
              <div key={item.label}>
                <button
                  onClick={() => setScannerOpen(!scannerOpen)}
                  className={cn(
                    'flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors',
                    'text-muted-foreground hover:text-foreground hover:bg-secondary/50',
                    pathname?.startsWith('/scanner') && 'text-primary',
                  )}
                >
                  <item.icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                  {scannerOpen ? (
                    <ChevronDown className="ml-auto h-4 w-4" />
                  ) : (
                    <ChevronRight className="ml-auto h-4 w-4" />
                  )}
                </button>
                {scannerOpen && item.children && (
                  <div className="mt-0.5 ml-4 space-y-0.5 border-l border-border pl-3">
                    {item.children.map((child) => (
                      <Link
                        key={child.href}
                        href={child.href}
                        className={cn(
                          'flex items-center gap-2.5 rounded-md px-3 py-1.5 text-sm transition-colors',
                          isActive(child.href)
                            ? 'bg-primary/10 text-primary font-medium'
                            : 'text-muted-foreground hover:text-foreground hover:bg-secondary/40',
                        )}
                        onClick={() => setMobileOpen(false)}
                      >
                        <child.icon className="h-3.5 w-3.5 shrink-0" />
                        {child.label}
                      </Link>
                    ))}
                  </div>
                )}
              </div>
            );
          }

          return (
            <Link
              key={item.href}
              href={item.href!}
              className={cn(
                'flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors',
                isActive(item.href!)
                  ? 'bg-primary/10 text-primary'
                  : 'text-muted-foreground hover:text-foreground hover:bg-secondary/50',
              )}
              onClick={() => setMobileOpen(false)}
            >
              <item.icon className="h-4 w-4 shrink-0" />
              {item.label}
            </Link>
          );
        })}
      </nav>

      {/* Footer */}
      <div className="border-t border-border px-5 py-3">
        <div className="flex items-center gap-2 text-[10px] text-muted-foreground">
          <div className="h-1.5 w-1.5 rounded-full bg-success animate-pulse-glow" />
          <span>System online · Demo workspace</span>
        </div>
      </div>
    </div>
  );

  return (
    <>
      {/* Mobile toggle */}
      <button
        className="fixed top-4 left-4 z-50 lg:hidden flex h-10 w-10 items-center justify-center rounded-lg bg-card border border-border"
        onClick={() => setMobileOpen(true)}
      >
        <Menu className="h-5 w-5" />
      </button>

      {/* Mobile overlay */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-background/80 backdrop-blur-sm lg:hidden"
          onClick={() => setMobileOpen(false)}
        />
      )}

      {/* Desktop sidebar */}
      <aside className="hidden lg:flex w-60 shrink-0 flex-col border-r border-border bg-card/50 backdrop-blur-sm sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile sidebar */}
      <aside
        className={cn(
          'fixed inset-y-0 left-0 z-40 w-64 transform border-r border-border bg-card transition-transform duration-200 lg:hidden',
          mobileOpen ? 'translate-x-0' : '-translate-x-full',
        )}
      >
        {sidebarContent}
      </aside>
    </>
  );
}
