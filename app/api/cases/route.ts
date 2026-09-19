import { NextRequest, NextResponse } from 'next/server';
import { supabase } from '@/lib/supabase';
import { CaseRow } from '@/lib/types';

export const runtime = 'nodejs';

export async function GET() {
  const { data, error } = await supabase
    .from('cases')
    .select('*')
    .order('created_at', { ascending: false });

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  return NextResponse.json({ cases: data as CaseRow[] });
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { title, description, severity, scanIds } = body;

    if (!title) {
      return NextResponse.json({ error: 'Case title is required.' }, { status: 400 });
    }

    const { data: caseData, error: caseError } = await supabase
      .from('cases')
      .insert({
        title,
        description: description || null,
        severity: severity || 'medium',
      })
      .select('id')
      .single();

    if (caseError) {
      return NextResponse.json({ error: caseError.message }, { status: 500 });
    }

    const caseId = caseData.id;

    // Associate scans if provided
    if (scanIds && Array.isArray(scanIds) && scanIds.length > 0) {
      const artifacts = scanIds.map((scanId: string) => ({
        case_id: caseId,
        scan_id: scanId,
      }));

      await supabase.from('case_artifacts').insert(artifacts);

      // Add timeline events
      const events = scanIds.map((scanId: string) => ({
        case_id: caseId,
        scan_id: scanId,
        event_type: 'artifact_added',
        title: 'Artifact added to case',
        description: 'Scan result associated with this investigation',
      }));
      await supabase.from('timeline_events').insert(events);
    }

    // Add case creation timeline event
    await supabase.from('timeline_events').insert({
      case_id: caseId,
      event_type: 'case_created',
      title: 'Case created',
      description: title,
    });

    return NextResponse.json({ caseId });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown error';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
