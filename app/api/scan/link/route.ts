import { NextRequest, NextResponse } from 'next/server';
import { analyzeLink } from '@/lib/analysis/link';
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

    let llmReasoning: string | undefined;
    const llmReady = isLLMConfigured();
    if (llmReady && analysis.urlInfo) {
      try {
        const userPrompt = `Analyze this URL:

URL: ${url}
PARSED COMPONENTS:
- Scheme: ${analysis.urlInfo.protocol}
- Hostname: ${analysis.urlInfo.hostname}
- Path: ${analysis.urlInfo.path}
- Query: ${analysis.urlInfo.query}
- Is IP address: ${analysis.urlInfo.isIp}
- TLD: .${analysis.urlInfo.tld}
- Subdomains: ${analysis.urlInfo.subdomains.length > 0 ? analysis.urlInfo.subdomains.join('.') : 'none'}

DETERMINISTIC EVIDENCE:
${analysis.factors.filter((f) => f.weight > 0).map((f) => `- [${f.category}] ${f.label}: ${f.detail} (+${f.weight})`).join('\n') || '- No specific indicators detected'}

INDICATORS:
${analysis.indicators.map((i) => `- [${i.severity}] ${i.type}: ${i.value}`).join('\n') || '- none'}

RISK SCORE: ${risk.score}/100 (${risk.band})
VERDICT FROM DETERMINISTIC ANALYSIS: ${risk.verdict}

EXTERNAL INTELLIGENCE STATUS — ALL UNAVAILABLE:
- Domain reputation: NOT CHECKED (no provider configured)
- IP reputation: NOT CHECKED
- Known-malware database: NOT CHECKED
- Phishing database: NOT CHECKED
- WHOIS/DNS: NOT CHECKED
- SSL/TLS certificate: NOT CHECKED

IMPORTANT: Do NOT call a domain malicious merely because it is unusual or has a small edit distance to a brand. If brand impersonation is inferred, explain why it is suspicious but NOT confirmed malicious without external reputation. The absence of external intelligence does NOT mean the URL is safe — it means its reputation is unknown.

This is a URL analysis — there is no email sender. Do NOT recommend "block sender."`;
        llmReasoning = await runLLM(IGRIS_SYSTEM_PROMPT, [{ role: 'user', content: userPrompt }], { maxTokens: 1000 });
      } catch {
        llmReasoning = undefined;
      }
    }

    const threatCategory = analysis.indicators.some((i) => i.type === 'brand_impersonation')
      ? 'brand_phishing'
      : analysis.indicators.some((i) => i.type === 'credential_path')
        ? 'credential_harvesting'
        : analysis.indicators.some((i) => i.type === 'punycode')
          ? 'homograph_attack'
          : 'suspicious_url';

    const evidenceCount = analysis.factors.filter((f) => f.weight > 0).length;
    const confidence = computeConfidence(evidenceCount, 'link', llmReady, false);
    const analysisCompletedAt = new Date().toISOString();

    const result: ScanResult = {
      scanType: 'link',
      verdict: risk.verdict,
      verdictLabel: risk.verdictLabel,
      riskScore: risk.score,
      riskBand: risk.band,
      threatCategory,
      confidence,
      severity: severityFromBand(risk.band),
      evidence: factorsToEvidence(risk.factors),
      indicators: analysis.indicators,
      explanation: llmReasoning || `URL structural analysis identified ${evidenceCount} risk factor(s). External threat intelligence — domain reputation, IP reputation, malware databases, phishing databases, WHOIS/DNS, and SSL/TLS verification — is NOT configured. The URL's reputation is unknown, not verified clean. Assessment is based on URL structure and heuristics only.`,
      recommendedActions: actionsForRisk(risk.verdict, 'link', threatCategory),
      limitations: standardLimitations('link'),
      llmReasoning,
      metadata: {
        hostname: analysis.urlInfo?.hostname,
        protocol: analysis.urlInfo?.protocol,
        isIp: analysis.urlInfo?.isIp,
        tld: analysis.urlInfo?.tld,
        threatIntelAvailable: false,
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
