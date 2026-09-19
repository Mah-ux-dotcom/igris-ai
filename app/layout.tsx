import './globals.css';
import type { Metadata } from 'next';
import { Inter } from 'next/font/google';
import { Sidebar } from '@/components/layout/sidebar';
import { Toaster } from '@/components/ui/sonner';

const inter = Inter({ subsets: ['latin'], variable: '--font-inter' });

export const metadata: Metadata = {
  title: 'Igris AI — Multimodal Threat Intelligence',
  description:
    'Igris AI analyzes emails, messages, links, documents, and audio — then correlates evidence across artifacts to investigate coordinated digital-fraud attacks.',
  openGraph: {
    title: 'Igris AI — Multimodal Intelligence for the Modern Threat',
    description:
      'Multimodal cybersecurity intelligence platform that detects, analyzes, correlates, and responds to coordinated social-engineering attacks.',
  },
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className="dark">
      <body className={`${inter.variable} font-sans antialiased`}>
        <div className="flex min-h-screen">
          <Sidebar />
          <main className="flex-1 lg:pl-0 overflow-x-hidden">
            <div className="mx-auto max-w-7xl px-4 py-6 md:px-6 lg:px-8">
              {children}
            </div>
          </main>
        </div>
        <Toaster />
      </body>
    </html>
  );
}
