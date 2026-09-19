import { NextRequest, NextResponse } from 'next/server';
import { supabase } from '@/lib/supabase';

export const runtime = 'nodejs';

export async function GET() {
  const [scansResult, casesResult] = await Promise.all([
    supabase.from('scans').select('id, scan_type, risk_score, risk_band, threat_category, severity, created_at'),
    supabase.from('cases').select('id, status, severity, correlated_risk_score, created_at'),
  ]);

  const scans = scansResult.data || [];
  const cases = casesResult.data || [];

  const totalScans = scans.length;
  const threatsDetected = scans.filter((s: { risk_score: number }) => s.risk_score >= 50).length;
  const criticalThreats = scans.filter((s: { risk_score: number }) => s.risk_score >= 75).length;
  const activeIncidents = cases.filter((c: { status: string }) => c.status === 'open' || c.status === 'investigating').length;
  const containedThreats = cases.filter((c: { status: string }) => c.status === 'contained' || c.status === 'resolved').length;

  const categoryCounts: Record<string, number> = {};
  for (const s of scans) {
    const cat = (s as { threat_category: string }).threat_category || 'unknown';
    categoryCounts[cat] = (categoryCounts[cat] || 0) + 1;
  }

  const typeCounts: Record<string, number> = {};
  for (const s of scans) {
    const t = (s as { scan_type: string }).scan_type;
    typeCounts[t] = (typeCounts[t] || 0) + 1;
  }

  // Recent scans
  const { data: recentScans } = await supabase
    .from('scans')
    .select('id, scan_type, input_summary, risk_score, risk_band, threat_category, created_at')
    .order('created_at', { ascending: false })
    .limit(10);

  // Recent cases
  const { data: recentCases } = await supabase
    .from('cases')
    .select('id, case_number, title, status, severity, correlated_risk_score, created_at')
    .order('created_at', { ascending: false })
    .limit(5);

  return NextResponse.json({
    stats: {
      totalScans,
      threatsDetected,
      criticalThreats,
      activeIncidents,
      containedThreats,
      suspiciousArtifacts: scans.filter((s: { risk_score: number }) => s.risk_score >= 25 && s.risk_score < 50).length,
    },
    categoryCounts,
    typeCounts,
    recentScans: recentScans || [],
    recentCases: recentCases || [],
  });
}
