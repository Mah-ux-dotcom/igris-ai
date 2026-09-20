import { NextRequest, NextResponse } from 'next/server';
import { analyzeLink, deriveLinkThreatCategory } from '@/lib/analysis/link';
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
    const { url } = body;

    if (!url || url.trim().length < 3) {
      return NextResponse.json(
        { error: 'A valid URL is required.' },
        { status: 400 },
      );
    }

    const analysis = analyzeLink(url);
    const risk = computeRisk(analysis.factors, 'link');
    const inputHash = crypto.createHash('sha256').update(url).digest('hex').slice(0, 16);
    const threatCategory = deriveLinkThreatCategory(analysis);

    let llmParsed: ReturnType<typeof parseScanLLMResponse> | undefined;
    let llmReasoning: string | undefined;
    const llmReady = isLLMConfigured() && !analysis.parseFailed;
    if (llmReady && analysis.urlInfo) {
      try {
        const evidenceLines = analysis.factors.filter((f) => f.weight > 0).map((f) => `- [${f.category}] ${f.label}: ${f.detail} (+${f.weight})`).join('\n') || '- No specific indicators detected';
        const contextLines = `PARSED COMPONENTS:
- Scheme: ${analysis.urlInfo.protocol}
- Hostname: ${analysis.urlInfo.hostname}
- Path: ${analysis.urlInfo.path}
- Query: ${analysis.urlInfo.query}
- Is IP address: ${analysis.urlInfo.isIp}
- TLD: .${analysis.urlInfo.tld}
- Registrable apex (bounded heuristic, not a full public-suffix resolution): ${analysis.hostnameApex?.apexDomain}`;
        const userPrompt = buildGenericUserPrompt({
          artifactLabel: 'URL',
          evidenceLines,
          contextLines,
          riskScore: risk.score,
          riskBand: risk.band,
          preliminaryVerdict: risk.verdict,
          externalStatusLines: '- Domain reputation: NOT CHECKED (no provider configured)\n- IP reputation: NOT CHECKED\n- Known-malware/phishing database: NOT CHECKED\n- WHOIS/DNS/domain age: NOT CHECKED\n- SSL/TLS certificate details: NOT CHECKED\n- Redirect-chain following: NOT PERFORMED (this URL was not actually fetched)',
          untrustedContent: `URL: ${url}`,
          extraInstruction: 'Do NOT call this domain malicious merely because it is unusual or has a small edit distance to a brand, and do NOT claim the URL is safe merely because no reputation database was checked — its reputation is unknown, not verified clean.',
        });
        const raw = await runLLM(buildGenericSystemPrompt('URL'), [{ role: 'user', content: userPrompt }], { maxTokens: 900 });
        llmParsed = parseScanLLMResponse(raw);
        llmReasoning = llmParsed.narrative;
      } catch {
        llmReasoning = undefined;
        llmParsed = undefined;
      }
    }

    const reconciliation = reconcileScanVerdict(risk.verdict, risk.score, llmParsed);
    const finalVerdict = analysis.parseFailed ? 'INCONCLUSIVE' : reconciliation.verdict;

    const evidenceCount = analysis.factors.filter((f) => f.weight > 0).length;
    let confidence = computeConfidence(evidenceCount, 'link', llmReady, false, {
      strongSignalCount: analysis.evidenceQuality.strongSignalCount,
      weakSignalCount: analysis.evidenceQuality.weakSignalCount,
      llmAgreement: llmParsed?.agreement,
    });
    if (reconciliation.confidenceCap !== undefined) confidence = Math.min(confidence, reconciliation.confidenceCap);
    if (analysis.finalDestinationUnknown) confidence = Math.min(confidence, 0.6);
    if (analysis.parseFailed) confidence = Math.min(confidence, 0.2);

    const analysisCompletedAt = new Date().toISOString();

    const fallbackParts: string[] = [];
    if (analysis.parseFailed) {
      fallbackParts.push('The provided text could not be parsed as a URL — analysis is inconclusive, not benign.');
    } else {
      fallbackParts.push(`URL structural analysis identified ${evidenceCount} risk factor(s).`);
      if (analysis.finalDestinationUnknown) fallbackParts.push('This URL is shortened or otherwise obscures its final destination — the actual target could not be verified.');
      fallbackParts.push('External threat intelligence — domain reputation, IP reputation, malware/phishing databases, WHOIS/DNS, and SSL/TLS verification — is NOT configured. The URL\'s reputation is unknown, not verified clean.');
    }
    if (reconciliation.reconciliationNote) fallbackParts.push(reconciliation.reconciliationNote);

    const result: ScanResult = {
      scanType: 'link',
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
      recommendedActions: actionsForRisk(finalVerdict, 'link', threatCategory),
      limitations: standardLimitations('link'),
      llmReasoning,
      metadata: {
        hostname: analysis.urlInfo?.hostname,
        apexDomain: analysis.hostnameApex?.apexDomain,
        protocol: analysis.urlInfo?.protocol,
        isIp: analysis.urlInfo?.isIp,
        tld: analysis.urlInfo?.tld,
        threatIntelAvailable: false,
        finalDestinationUnknown: analysis.finalDestinationUnknown,
        parseFailed: analysis.parseFailed,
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
        scan_type: 'link',
        input_summary: url,
        input_hash: inputHash,
        raw_input: { url },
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
