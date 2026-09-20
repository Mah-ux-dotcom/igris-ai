import { NextRequest, NextResponse } from 'next/server';
import { analyzeText, deriveTextThreatCategory } from '@/lib/analysis/text';
import { computeRisk, factorsToEvidence, actionsForRisk, standardLimitations, computeConfidence } from '@/lib/risk-engine';
import { ScanResult, severityFromBand, verdictLabel as verdictLabelFor } from '@/lib/types';
import { runLLM, isLLMConfigured } from '@/lib/llm';
import { buildGenericSystemPrompt, buildGenericUserPrompt, parseScanLLMResponse, reconcileScanVerdict } from '@/lib/analysis/scan-llm';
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
    const threatCategory = deriveTextThreatCategory(analysis);

    let llmParsed: ReturnType<typeof parseScanLLMResponse> | undefined;
    let llmReasoning: string | undefined;
    const llmReady = isLLMConfigured();
    if (llmReady) {
      try {
        const evidenceLines = analysis.factors.filter((f) => f.weight > 0).map((f) => `- [${f.category}] ${f.label}: ${f.detail} (+${f.weight})`).join('\n') || '- No specific indicators detected';
        const contextLines = `CONTEXTUAL SIGNAL SUMMARY:
- Authority claims: ${analysis.impersonation.authorityClaims.join(', ') || 'none'}
- OTP/code relay requests: ${analysis.otpRelayPhrases.join(', ') || 'none'}
- Prize/reward claim + fee request combo: ${analysis.prizeSignals.claim.length > 0 && analysis.prizeSignals.feeRequest.length > 0 ? 'YES' : 'no'}
- Credential request (strong): ${analysis.credentialSignals.strong.join(', ') || 'none'}
- Credential negation/benign-warning detected: ${analysis.credentialSignals.negated.join(', ') || 'none'}
- Financial destination-change phrases: ${analysis.financialSignals.destinationChange.join(', ') || 'none'}
- URLs found: ${analysis.extractedUrls.length > 0 ? analysis.extractedUrls.join(', ') : 'none'}`;
        const userPrompt = buildGenericUserPrompt({
          artifactLabel: `${channel || 'text'} message`,
          evidenceLines,
          contextLines,
          riskScore: risk.score,
          riskBand: risk.band,
          preliminaryVerdict: risk.verdict,
          externalStatusLines: '- Sender verification: NOT POSSIBLE for text messages\n- URL reputation: NOT CHECKED (no provider configured)\n- No external threat-intelligence provider is configured.',
          untrustedContent: text.slice(0, 2000),
          extraInstruction: '"urgent" or "password" appearing alone is NOT sufficient for a phishing verdict — evaluate whether the combination of signals is materially suspicious.',
        });
        const raw = await runLLM(buildGenericSystemPrompt(`${channel || 'text'} message`), [{ role: 'user', content: userPrompt }], { maxTokens: 1000 });
        llmParsed = parseScanLLMResponse(raw);
        llmReasoning = llmParsed.narrative;
      } catch {
        llmReasoning = undefined;
        llmParsed = undefined;
      }
    }

    const reconciliation = reconcileScanVerdict(risk.verdict, risk.score, llmParsed);
    const finalVerdict = reconciliation.verdict;

    const evidenceCount = analysis.factors.filter((f) => f.weight > 0).length;
    let confidence = computeConfidence(evidenceCount, 'text', llmReady, false, {
      strongSignalCount: analysis.evidenceQuality.strongSignalCount,
      weakSignalCount: analysis.evidenceQuality.weakSignalCount,
      llmAgreement: llmParsed?.agreement,
    });
    if (reconciliation.confidenceCap !== undefined) confidence = Math.min(confidence, reconciliation.confidenceCap);

    const analysisCompletedAt = new Date().toISOString();

    const fallbackParts: string[] = [`Analysis identified ${evidenceCount} risk factor(s) in the message. Sender identity could not be verified for text messages.`];
    if (analysis.otpRelayPhrases.length > 0) fallbackParts.push('Message asks the recipient to relay a verification code — a known account-takeover technique.');
    if (analysis.extractedUrls.length > 0) fallbackParts.push('URLs were found in the message and independently analyzed.');
    fallbackParts.push('External URL reputation and sender-verification services are not configured.');
    if (reconciliation.reconciliationNote) fallbackParts.push(reconciliation.reconciliationNote);

    const result: ScanResult = {
      scanType: 'text',
      verdict: finalVerdict,
      verdictLabel: verdictLabelFor(finalVerdict),
      riskScore: risk.score,
      riskBand: risk.band,
      threatCategory,
      confidence,
      severity: severityFromBand(risk.band),
      evidence: factorsToEvidence(risk.factors),
      indicators: analysis.indicators,
      explanation: llmReasoning || fallbackParts.join(' '),
      recommendedActions: actionsForRisk(finalVerdict, 'text', threatCategory),
      limitations: standardLimitations('text'),
      llmReasoning,
      metadata: {
        channel: channel || 'text',
        urlCount: analysis.extractedUrls.length,
        urgencyCount: analysis.urgencyPhrases.length,
        isBEC: analysis.impersonation.isBEC,
        llmUsed: llmReady,
        llmAgreement: llmParsed?.agreement || null,
        deterministicVerdict: risk.verdict,
        needsManualReview: reconciliation.needsManualReview,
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
