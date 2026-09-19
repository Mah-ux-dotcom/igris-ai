import { NextRequest, NextResponse } from 'next/server';
import { supabase } from '@/lib/supabase';
import { correlateArtifacts } from '@/lib/correlation';
import { runLLM, isLLMConfigured } from '@/lib/llm';
import { ScanRow, CorrelationFactor } from '@/lib/types';

export const runtime = 'nodejs';

export async function GET(
  req: NextRequest,
  { params }: { params: { id: string } },
) {
  const caseId = params.id;

  const [caseResult, artifactsResult, notesResult, timelineResult] = await Promise.all([
    supabase.from('cases').select('*').eq('id', caseId).maybeSingle(),
    supabase
      .from('case_artifacts')
      .select('id, case_id, scan_id, relationship_note, created_at, scan:scans(*)')
      .eq('case_id', caseId)
      .order('created_at', { ascending: true }),
    supabase
      .from('case_notes')
      .select('*')
      .eq('case_id', caseId)
      .order('created_at', { ascending: false }),
    supabase
      .from('timeline_events')
      .select('*')
      .eq('case_id', caseId)
      .order('created_at', { ascending: true }),
  ]);

  if (caseResult.error) {
    return NextResponse.json({ error: caseResult.error.message }, { status: 500 });
  }

  if (!caseResult.data) {
    return NextResponse.json({ error: 'Case not found.' }, { status: 404 });
  }

  return NextResponse.json({
    case: caseResult.data,
    artifacts: artifactsResult.data || [],
    notes: notesResult.data || [],
    timeline: timelineResult.data || [],
  });
}

export async function PATCH(
  req: NextRequest,
  { params }: { params: { id: string } },
) {
  const caseId = params.id;
  const body = await req.json();
  const { title, description, severity, status, assignedAnalyst } = body;

  const update: Record<string, unknown> = {};
  if (title !== undefined) update.title = title;
  if (description !== undefined) update.description = description;
  if (severity !== undefined) update.severity = severity;
  if (status !== undefined) update.status = status;
  if (assignedAnalyst !== undefined) update.assigned_analyst = assignedAnalyst;

  const { data, error } = await supabase
    .from('cases')
    .update(update)
    .eq('id', caseId)
    .select('*')
    .single();

  if (error) {
    return NextResponse.json({ error: error.message }, { status: 500 });
  }

  if (status) {
    await supabase.from('timeline_events').insert({
      case_id: caseId,
      event_type: 'status_change',
      title: `Status changed to ${status}`,
      description: `Case status updated to: ${status}`,
    });
  }

  return NextResponse.json({ case: data });
}

export async function POST(
  req: NextRequest,
  { params }: { params: { id: string } },
) {
  const caseId = params.id;

  try {
    const body = await req.json();
    const { action } = body;

    if (action === 'add_artifact') {
      const { scanId, relationshipNote } = body;
      if (!scanId) return NextResponse.json({ error: 'scanId required' }, { status: 400 });

      const { error } = await supabase
        .from('case_artifacts')
        .insert({ case_id: caseId, scan_id: scanId, relationship_note: relationshipNote || null });

      if (error) {
        return NextResponse.json({ error: error.message }, { status: 500 });
      }

      await supabase.from('timeline_events').insert({
        case_id: caseId,
        scan_id: scanId,
        event_type: 'artifact_added',
        title: 'Artifact added to case',
        description: relationshipNote || 'Scan result associated with this investigation',
      });

      return NextResponse.json({ success: true });
    }

    if (action === 'add_note') {
      const { note } = body;
      if (!note) return NextResponse.json({ error: 'note required' }, { status: 400 });

      const { data, error } = await supabase
        .from('case_notes')
        .insert({ case_id: caseId, note })
        .select('*')
        .single();

      if (error) return NextResponse.json({ error: error.message }, { status: 500 });

      await supabase.from('timeline_events').insert({
        case_id: caseId,
        event_type: 'note_added',
        title: 'Analyst note added',
        description: note.slice(0, 200),
      });

      return NextResponse.json({ note: data });
    }

    if (action === 'correlate') {
      const { data: artifacts } = await supabase
        .from('case_artifacts')
        .select('scan:scans(*)')
        .eq('case_id', caseId);

      const scans: ScanRow[] = (artifacts || [])
        .map((a: Record<string, unknown>) => a.scan as ScanRow)
        .filter(Boolean);

      if (scans.length < 2) {
        return NextResponse.json({
          error: 'At least two artifacts are required for correlation.',
        }, { status: 400 });
      }

      const correlation = correlateArtifacts(scans);

      let llmInterpretation: string | undefined;
      if (isLLMConfigured()) {
        try {
          const correlationPrompt = `You are Igris AI, a multimodal threat correlation engine. You receive deterministic correlation evidence across multiple cybersecurity artifacts. Your job is to interpret whether these artifacts represent a coordinated attack.

STRICT RULES:
1. Use confidence-aware language. Do NOT say "confirmed attack" unless evidence is strong.
2. Do NOT fabricate evidence or claim external intelligence was checked.
3. Distinguish between OBSERVED CORRELATION EVIDENCE, INTERPRETATION, and UNKNOWN.
4. If correlation is weak, state that clearly — do not inflate the threat.

Format your response as:

OBSERVED CORRELATION EVIDENCE:
[List the deterministic correlation factors]

INTERPRETATION:
[2-3 paragraphs explaining whether these artifacts represent a coordinated attack]

UNKNOWN:
[What could not be verified — external intelligence, timeline gaps, etc.]

CONCLUSION:
[1-2 sentence assessment with confidence level]

RECOMMENDED INVESTIGATIVE STEPS:
[Specific actions tied to the evidence]`;
          const userPrompt = `Correlate these ${scans.length} artifacts:

ARTIFACTS:
${scans.map((s, i) => `Artifact ${i + 1} [${s.scan_type}]: Verdict=${s.verdict || 'unknown'}, Risk=${s.risk_score}/${s.risk_band}, Category=${s.threat_category}
Summary: ${s.input_summary}
Key indicators: ${s.indicators.slice(0, 3).map(ind => ind.value).join(', ') || 'none'}`).join('\n\n')}

DETERMINISTIC CORRELATION EVIDENCE:
- Coordinated: ${correlation.isCoordinated}
- Correlation points: ${correlation.correlatedRiskScore - Math.max(...scans.map(s => s.risk_score))}
- Factors: ${correlation.factors.map(f => `${f.factor} (+${f.weight})`).join('; ') || 'none'}
- Relationships: ${correlation.relationships.map(r => r.label).join('; ') || 'none'}

External threat intelligence: NOT CONFIGURED (no provider available)
Do NOT claim artifacts are definitely connected unless evidence is strong.`;
          llmInterpretation = await runLLM(correlationPrompt, [{ role: 'user', content: userPrompt }], { maxTokens: 1000 });
        } catch {
          llmInterpretation = undefined;
        }
      }

      // Update case with correlation results
      const factors: CorrelationFactor[] = correlation.factors;
      await supabase
        .from('cases')
        .update({
          correlation_summary: llmInterpretation || correlation.correlationSummary,
          correlated_risk_score: correlation.correlatedRiskScore,
          correlation_factors: factors,
        })
        .eq('id', caseId);

      // Add timeline event
      await supabase.from('timeline_events').insert({
        case_id: caseId,
        event_type: 'correlation',
        title: correlation.isCoordinated ? 'Coordinated incident detected' : 'Correlation analysis completed',
        description: `Correlated risk: ${correlation.correlatedRiskScore}/100. ${correlation.factors.length} factors identified.`,
        severity: correlation.isCoordinated ? 'critical' : 'medium',
      });

      return NextResponse.json({
        ...correlation,
        llmInterpretation,
      });
    }

    return NextResponse.json({ error: 'Unknown action.' }, { status: 400 });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown error';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
