import { NextRequest, NextResponse } from 'next/server';
import { analyzeEmail } from '@/lib/analysis/email';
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

    let llmReasoning: string | undefined;
    const llmReady = isLLMConfigured();
    if (llmReady) {
      try {
        const userPrompt = `Analyze this email:

FROM: ${sender}
REPLY-TO: ${replyTo || '(not set)'}
SUBJECT: ${subject}
BODY:
${emailBody.slice(0, 2000)}

DETERMINISTIC EVIDENCE EXTRACTED BY TECHNICAL SCANNERS:
- Sender domain: ${analysis.senderDomain}
- Brand impersonation detected: ${analysis.brandImpersonation ? `suspected ${analysis.brandImpersonation.brand} (edit distance ${analysis.brandImpersonation.distance})` : 'none detected'}
- Reply-to mismatch: ${analysis.replyToMismatch ? 'YES — reply-to domain differs from sender domain' : 'no'}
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
- Sender reputation: NOT CHECKED (no provider configured)
- DMARC/SPF/DKIM: NOT CHECKED
- Domain reputation: NOT CHECKED
- No external threat-intelligence provider is configured.

Remember: do NOT invent evidence. Only interpret the evidence above.`;
        llmReasoning = await runLLM(IGRIS_SYSTEM_PROMPT, [{ role: 'user', content: userPrompt }], { maxTokens: 1000 });
      } catch {
        llmReasoning = undefined;
      }
    }

    const threatCategory = analysis.credentialPhrases.length > 0
      ? 'credential_phishing'
      : analysis.financialPhrases.length > 0
        ? 'financial_fraud_bec'
        : analysis.impersonationPhrases.length > 0
          ? 'executive_impersonation'
          : analysis.brandImpersonation
            ? 'brand_phishing'
            : 'suspicious_email';

    const evidenceCount = analysis.factors.filter((f) => f.weight > 0).length;
    const confidence = computeConfidence(evidenceCount, 'email', llmReady, false);

    const analysisCompletedAt = new Date().toISOString();

    const result: ScanResult = {
      scanType: 'email',
      verdict: risk.verdict,
      verdictLabel: risk.verdictLabel,
      riskScore: risk.score,
      riskBand: risk.band,
      threatCategory,
      confidence,
      severity: severityFromBand(risk.band),
      evidence: factorsToEvidence(risk.factors),
      indicators: analysis.indicators,
      explanation: llmReasoning || `Deterministic analysis identified ${evidenceCount} risk factor(s). ${analysis.brandImpersonation ? `Sender domain appears to impersonate ${analysis.brandImpersonation.brand}. ` : ''}${analysis.replyToMismatch ? 'Reply-to address does not match sender domain. ' : ''}${analysis.credentialPhrases.length > 0 ? 'Message requests credentials. ' : ''}${analysis.financialPhrases.length > 0 ? 'Message contains financial/payment requests. ' : ''}External sender-reputation and email authentication (DMARC/SPF/DKIM) services are not configured.`,
      recommendedActions: actionsForRisk(risk.verdict, 'email', threatCategory),
      limitations: standardLimitations('email'),
      llmReasoning,
      metadata: {
        senderDomain: analysis.senderDomain,
        urlCount: analysis.extractedUrls.length,
        urgencyCount: analysis.urgencyPhrases.length,
        llmUsed: llmReady,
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
