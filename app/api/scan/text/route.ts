import { NextRequest, NextResponse } from 'next/server';
import { analyzeText } from '@/lib/analysis/text';
import { computeRisk, factorsToEvidence, actionsForRisk, standardLimitations, computeConfidence } from '@/lib/risk-engine';
import { ScanResult, severityFromBand } from '@/lib/types';
import { runLLM, isLLMConfigured, IGRIS_SYSTEM_PROMPT } from '@/lib/llm';
import { supabase } from '@/lib/supabase';
import crypto from 'crypto';

export const runtime = 'nodejs';

export async function POST(req: NextRequest) {
  const analysisStartedAt = new Date().toISOString();
  try {
    const body = await req.json();
    const { text, channel } = body;

    if (!text || text.trim().length < 5) {
      return NextResponse.json(
        { error: 'Text content is required (minimum 5 characters).' },
        { status: 400 },
      );
    }

    const analysis = analyzeText(text, channel);
    const risk = computeRisk(analysis.factors, 'text');
    const inputHash = crypto.createHash('sha256').update(text).digest('hex').slice(0, 16);

    let llmReasoning: string | undefined;
    const llmReady = isLLMConfigured();
    if (llmReady) {
      try {
        const userPrompt = `Analyze this ${channel || 'text'} message:

"${text.slice(0, 2000)}"

DETERMINISTIC EVIDENCE:
- URLs found: ${analysis.extractedUrls.length > 0 ? analysis.extractedUrls.join(', ') : 'none'}
- Urgency phrases: ${analysis.urgencyPhrases.join(', ') || 'none'}
- Financial phrases: ${analysis.financialPhrases.join(', ') || 'none'}
- Credential phrases: ${analysis.credentialPhrases.join(', ') || 'none'}
- Impersonation phrases: ${analysis.impersonationPhrases.join(', ') || 'none'}
- AI-generated content signals: ${analysis.aiSignals.join('; ') || 'none'}

INDICATORS:
${analysis.indicators.map((i) => `- [${i.severity}] ${i.type}: ${i.value}`).join('\n') || '- none'}

RISK SCORE: ${risk.score}/100 (${risk.band})
VERDICT FROM DETERMINISTIC ANALYSIS: ${risk.verdict}

EXTERNAL INTELLIGENCE STATUS:
- Sender verification: NOT POSSIBLE for text messages
- URL reputation: NOT CHECKED (no provider configured)
- No external threat-intelligence provider is configured.

Remember: "urgent" alone is NOT sufficient for phishing. Evaluate whether the combination of signals is materially suspicious. Do NOT invent evidence.`;
        llmReasoning = await runLLM(IGRIS_SYSTEM_PROMPT, [{ role: 'user', content: userPrompt }], { maxTokens: 1000 });
      } catch {
        llmReasoning = undefined;
      }
    }

    const threatCategory = analysis.credentialPhrases.length > 0
      ? 'credential_phishing'
      : analysis.financialPhrases.length > 0
        ? 'financial_scam'
        : analysis.impersonationPhrases.length > 0
          ? 'impersonation'
          : analysis.urgencyPhrases.length > 0
            ? 'social_engineering'
            : 'suspicious_message';

    const evidenceCount = analysis.factors.filter((f) => f.weight > 0).length;
    const confidence = computeConfidence(evidenceCount, 'text', llmReady, false);
    const analysisCompletedAt = new Date().toISOString();

    const result: ScanResult = {
      scanType: 'text',
      verdict: risk.verdict,
      verdictLabel: risk.verdictLabel,
      riskScore: risk.score,
      riskBand: risk.band,
      threatCategory,
      confidence,
      severity: severityFromBand(risk.band),
      evidence: factorsToEvidence(risk.factors),
      indicators: analysis.indicators,
      explanation: llmReasoning || `Analysis identified ${evidenceCount} risk factor(s) in the message. Sender identity could not be verified for text messages. ${analysis.extractedUrls.length > 0 ? 'URLs were found in the message. ' : ''}External URL reputation services are not configured.`,
      recommendedActions: actionsForRisk(risk.verdict, 'text', threatCategory),
      limitations: standardLimitations('text'),
      llmReasoning,
      metadata: {
        channel: channel || 'text',
        urlCount: analysis.extractedUrls.length,
        urgencyCount: analysis.urgencyPhrases.length,
        llmUsed: llmReady,
        analysisStartedAt,
        analysisCompletedAt,
      },
      analysisStartedAt,
      analysisCompletedAt,
    };

    const { data } = await supabase
      .from('scans')
      .insert({
        scan_type: 'text',
        input_summary: text.slice(0, 100),
        input_hash: inputHash,
        raw_input: { text: text.slice(0, 5000), channel },
        verdict: result.verdict,
        risk_score: result.riskScore,
        risk_band: result.riskBand,
        threat_category: result.threatCategory,
        confidence: result.confidence,
        severity: result.severity,
        evidence: result.evidence,
        indicators: result.indicators,
        explanation: result.explanation,
        recommended_actions: result.recommendedActions,
        limitations: result.limitations,
        llm_reasoning: result.llmReasoning || null,
        metadata: result.metadata,
      })
      .select('id')
      .single();

    return NextResponse.json({ ...result, scanId: data?.id });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown error';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
