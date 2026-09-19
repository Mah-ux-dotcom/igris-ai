import { NextRequest, NextResponse } from 'next/server';
import { supabase } from '@/lib/supabase';
import { ScanRow } from '@/lib/types';

export const runtime = 'nodejs';

export async function GET(req: NextRequest) {
  const { searchParams } = new URL(req.url);
  const query = searchParams.get('q');
  const type = searchParams.get('type');

  if (!query || query.trim().length < 2) {
    return NextResponse.json({ results: [] });
  }

  const q = query.trim();

  // Search scans
  const { data: scans } = await supabase
    .from('scans')
    .select('id, scan_type, input_summary, risk_score, risk_band, threat_category, created_at')
    .or(`input_summary.ilike.%${q}%,verdict.ilike.%${q}%,threat_category.ilike.%${q}%`)
    .limit(10);

  // Search cases
  const { data: cases } = await supabase
    .from('cases')
    .select('id, case_number, title, status, severity, created_at')
    .or(`title.ilike.%${q}%,description.ilike.%${q}%,case_number.ilike.%${q}%`)
    .limit(10);

  const results: Array<{
    type: string;
    id: string;
    title: string;
    subtitle: string;
    href: string;
    riskScore?: number;
  }> = [];

  for (const scan of (scans as ScanRow[]) || []) {
    results.push({
      type: scan.scan_type,
      id: scan.id,
      title: scan.input_summary || scan.scan_type,
      subtitle: `${scan.threat_category || 'scan'} · ${scan.risk_band}`,
      href: `/scanner/${scan.scan_type}?scan=${scan.id}`,
      riskScore: scan.risk_score,
    });
  }

  for (const c of cases || []) {
    results.push({
      type: 'case',
      id: c.id,
      title: c.title,
      subtitle: `${c.case_number} · ${c.status}`,
      href: `/cases/${c.id}`,
    });
  }

  if (type) {
    const filtered = results.filter((r) => r.type === type);
    return NextResponse.json({ results: filtered });
  }

  return NextResponse.json({ results });
}
