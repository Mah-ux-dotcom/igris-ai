import { NextRequest, NextResponse } from 'next/server';
import { analyzeEmail, deriveEmailThreatCategory } from '@/lib/analysis/email';
import { computeRisk, factorsToEvidence, actionsForRisk, standardLimitations, computeConfidence } from '@/lib/risk-engine';
import { ScanResult, severityFromBand, verdictLabel as verdictLabelFor } from '@/lib/types';
import { runLLM, isLLMConfigured } from '@/lib/llm';
import { EMAIL_SYSTEM_PROMPT, buildEmailUserPrompt, parseEmailLLMResponse, reconcileVerdict } from '@/lib/analysis/email-llm';
import { supabase } from '@/lib/supabase';
import crypto from 'crypto';

export const runtime = 'nodejs';

export async function POST(req: NextRequest) {
  const analysisStartedAt = new Date().toISOString();
  try {
    const body = await req.json();
    const { sender, replyTo, subject, body: emailBody, recipient } = body;

    if (!sender || !subject || !emailBody) {
      return NextResponse.json(
        { error: 'Sender, subject, and body are required.' },
        { status: 400 },
      );
    }

    const analysis = analyzeEmail({ sender, replyTo, subject, body: emailBody, recipient });
    const risk = computeRisk(analysis.factors, 'email');

    const inputHash = crypto
      .createHash('sha256')
      .update(`${sender}|${subject}|${emailBody}`)
      .digest('hex')
      .slice(0, 16);

    const threatCategory = deriveEmailThreatCategory(analysis);

    // ------------------------------------------------------------------
    // LLM validation layer (email-specific prompt; never writes evidence,
    // only narrates and may bound the final verdict toward INCONCLUSIVE —
    // see reconcileVerdict).
    // ------------------------------------------------------------------
    let llmReasoning: string | undefined;
    let llmParsed: ReturnType<typeof parseEmailLLMResponse> | undefined;
    const llmReady = isLLMConfigured();
    if (llmReady) {
      try {
        const userPrompt = buildEmailUserPrompt({
          sender,
          replyTo,
          subject,
          body: emailBody,
          analysis,
          riskScore: risk.score,
          riskBand: risk.band,
          preliminaryVerdict: risk.verdict,
        });
        const rawLLMResponse = await runLLM(EMAIL_SYSTEM_PROMPT, [{ role: 'user', content: userPrompt }], { maxTokens: 1100 });
        llmParsed = parseEmailLLMResponse(rawLLMResponse);
        llmReasoning = llmParsed.narrative;
      } catch {
        llmReasoning = undefined;
        llmParsed = undefined;
      }
    }
    const llmAgreement = llmParsed?.agreement;

    const reconciliation = reconcileVerdict(risk.verdict, risk.score, llmParsed);
    const finalVerdict = reconciliation.verdict;

    const evidenceCount = analysis.factors.filter((f) => f.weight > 0).length;
    let confidence = computeConfidence(evidenceCount, 'email', llmReady, false, {
      strongSignalCount: analysis.evidenceQuality.strongSignalCount,
      weakSignalCount: analysis.evidenceQuality.weakSignalCount,
      llmAgreement,
    });
    if (reconciliation.confidenceCap !== undefined) {
      confidence = Math.min(confidence, reconciliation.confidenceCap);
    }

    const analysisCompletedAt = new Date().toISOString();

    const fallbackExplanationParts: string[] = [`Deterministic analysis identified ${evidenceCount} risk factor(s).`];
    if (analysis.impersonation.isBEC) fallbackExplanationParts.push('Message combines an executive authority claim with a financial request — consistent with Business Email Compromise.');
    else if (analysis.impersonation.authorityClaims.length > 0) fallbackExplanationParts.push('Message includes an executive authority claim.');
    if (analysis.brandImpersonation) fallbackExplanationParts.push(`Sender domain appears to impersonate ${analysis.brandImpersonation.brand}.`);
    if (analysis.replyToMismatch) fallbackExplanationParts.push('Reply-to address does not match sender domain.');
    if (analysis.credentialSignals.strong.length > 0) fallbackExplanationParts.push('Message directly requests credentials.');
    if (analysis.financialSignals.strong.length > 0 || analysis.financialSignals.destinationChange.length > 0) fallbackExplanationParts.push('Message contains a direct financial/payment request.');
    fallbackExplanationParts.push('External sender-reputation and email authentication (DMARC/SPF/DKIM) services are not configured — this assessment does not include them.');
    if (reconciliation.reconciliationNote) fallbackExplanationParts.push(reconciliation.reconciliationNote);

    const result: ScanResult = {
      scanType: 'email',
      verdict: finalVerdict,
      verdictLabel: verdictLabelFor(finalVerdict),
      riskScore: risk.score,
      riskBand: risk.band,
      threatCategory,
      confidence,
      severity: severityFromBand(risk.band),
      evidence: factorsToEvidence(risk.factors),
      indicators: analysis.indicators,
      explanation: llmReasoning || fallbackExplanationParts.join(' '),
      recommendedActions: actionsForRisk(finalVerdict, 'email', threatCategory),
      limitations: standardLimitations('email'),
      llmReasoning,
      metadata: {
        senderDomain: analysis.senderDomain,
        senderDisplayName: analysis.senderDisplayName,
        urlCount: analysis.extractedUrls.length,
        urgencyCount: analysis.urgencyPhrases.length,
        isBEC: analysis.impersonation.isBEC,
        llmUsed: llmReady,
        llmAgreement: llmAgreement || null,
        deterministicVerdict: risk.verdict,
        deterministicScore: risk.score,
        needsManualReview: reconciliation.needsManualReview,
        headerAnalysisAvailable: analysis.headerAnalysisAvailable,
        analysisStartedAt,
        analysisCompletedAt,
      },
      analysisStartedAt,
      analysisCompletedAt,
    };

    const { data, error: dbError } = await supabase
      .from('scans')
      .insert({
        scan_type: 'email',
        input_summary: `From: ${sender} | Subject: ${subject}`,
        input_hash: inputHash,
        raw_input: { sender, replyTo, subject, body: emailBody.slice(0, 5000), recipient },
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

    if (dbError) {
      console.error('DB error:', dbError);
    }

    return NextResponse.json({ ...result, scanId: data?.id });
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unknown error';
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
