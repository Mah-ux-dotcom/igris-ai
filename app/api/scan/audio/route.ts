import { NextRequest, NextResponse } from 'next/server';
import { analyzeAudio, AudioInput } from '@/lib/analysis/audio';
import { computeRisk, factorsToEvidence, actionsForRisk, standardLimitations, computeConfidence } from '@/lib/risk-engine';
import { ScanResult, severityFromBand } from '@/lib/types';
import { runLLM, isLLMConfigured, IGRIS_SYSTEM_PROMPT } from '@/lib/llm';
import { supabase } from '@/lib/supabase';
import crypto from 'crypto';

export const runtime = 'nodejs';

const MAX_AUDIO_SIZE = 25 * 1024 * 1024;

export async function POST(req: NextRequest) {
  const analysisStartedAt = new Date().toISOString();
  try {
    const formData = await req.formData();
    const file = formData.get('file') as File | null;

    if (!file) {
      return NextResponse.json({ error: 'No audio file provided.' }, { status: 400 });
    }

    if (file.size > MAX_AUDIO_SIZE) {
      return NextResponse.json(
        { error: `File too large. Maximum size is ${MAX_AUDIO_SIZE / (1024 * 1024)} MB.` },
        { status: 413 },
      );
    }

    const allowedMime = ['audio/mpeg', 'audio/wav', 'audio/x-wav', 'audio/wave', 'audio/ogg', 'audio/webm', 'audio/mp4', 'audio/aac', 'audio/flac', 'audio/x-m4a', 'audio/m4a', 'application/octet-stream'];
    const allowedExt = ['.mp3', '.wav', '.ogg', '.webm', '.m4a', '.aac', '.flac', '.mp4'];
    const fileExt = '.' + (file.name.split('.').pop() || '').toLowerCase();

    if (!allowedMime.includes(file.type) && !allowedExt.includes(fileExt)) {
      return NextResponse.json(
        { error: `Unsupported audio format: ${file.type || fileExt}. Supported: MP3, WAV, OGG, M4A, AAC, FLAC.` },
        { status: 415 },
      );
    }

    const arrayBuffer = await file.arrayBuffer();
    const input: AudioInput = {
      fileName: file.name,
      fileSize: file.size,
      mimeType: file.type || 'audio/mpeg',
      arrayBuffer,
    };

    const analysis = analyzeAudio(input);
    const risk = computeRisk(analysis.factors.filter((f) => f.weight > 0), 'audio');
    const inputHash = crypto.createHash('sha256').update(Buffer.from(arrayBuffer)).digest('hex').slice(0, 16);

    let llmReasoning: string | undefined;
    const llmReady = isLLMConfigured();
    if (llmReady) {
      try {
        const userPrompt = `Assess this audio file for potential synthetic/deepfake characteristics:

FILE: ${file.name}
SIZE: ${input.fileSize} bytes
FORMAT: ${analysis.format}
DURATION: ${analysis.duration ? analysis.duration.toFixed(1) + 's' : 'unknown'}

TECHNICAL FINDINGS (metadata-based only):
${analysis.detectedAnomalies.length > 0 ? analysis.detectedAnomalies.map((a) => `- ${a}`).join('\n') : '- No metadata anomalies detected'}

ANALYSIS PERFORMED:
${analysis.analysisPerformed.map((a) => `- ${a}`).join('\n')}

ANALYSIS UNAVAILABLE — NOT PERFORMED:
${analysis.analysisUnavailable.map((a) => `- ${a}`).join('\n')}

RISK SCORE: ${risk.score}/100 (${risk.band})
VERDICT FROM DETERMINISTIC ANALYSIS: ${risk.verdict}

CRITICAL CONSTRAINTS:
- A dedicated deepfake-detection ML model is NOT connected
- Spectral analysis is NOT available
- Speaker voiceprint comparison is NOT available
- Do NOT claim the audio is "definitely AI-generated" or "definitely authentic"
- Do NOT claim any analysis was performed that was not actually performed
- Use cautious language: "consistent with", "may warrant further investigation", "cannot confirm or rule out"

The correct response when evidence is insufficient is INCONCLUSIVE, not a definitive benign or malicious verdict.`;
        llmReasoning = await runLLM(IGRIS_SYSTEM_PROMPT, [{ role: 'user', content: userPrompt }], { maxTokens: 1000 });
      } catch {
        llmReasoning = undefined;
      }
    }

    // Audio without a deepfake model is inherently INCONCLUSIVE if no strong anomalies
    let finalVerdict = risk.verdict;
    if (risk.score === 0) {
      finalVerdict = 'INCONCLUSIVE';
    }

    const threatCategory = 'audio_deepfake_assessment';
    const evidenceCount = analysis.factors.filter((f) => f.weight > 0).length;
    const confidence = computeConfidence(evidenceCount, 'audio', llmReady, false);
    const analysisCompletedAt = new Date().toISOString();

    const result: ScanResult = {
      scanType: 'audio',
      verdict: finalVerdict,
      verdictLabel: finalVerdict === 'INCONCLUSIVE' ? 'Inconclusive' : risk.verdictLabel,
      riskScore: risk.score,
      riskBand: risk.band,
      threatCategory,
      confidence,
      severity: severityFromBand(risk.band),
      evidence: factorsToEvidence(analysis.factors),
      indicators: analysis.indicators,
      explanation: llmReasoning || `Audio metadata analysis ${analysis.detectedAnomalies.length > 0 ? `identified ${analysis.detectedAnomalies.length} anomaly/anomalies: ${analysis.detectedAnomalies.join('; ')}. However, ` : 'identified no metadata anomalies. '}a dedicated deepfake-detection model is not connected, so definitive classification is not possible. Spectral analysis, voiceprint comparison, and temporal coherence deep analysis are unavailable. ${analysis.detectedAnomalies.length > 0 ? 'The available evidence may warrant further investigation but does not confirm manipulation.' : 'Without specialized tooling, the audio cannot be definitively classified as synthetic or authentic.'}`,
      recommendedActions: actionsForRisk(finalVerdict, 'audio', 'audio_deepfake'),
      limitations: standardLimitations('audio'),
      llmReasoning,
      metadata: {
        fileName: file.name,
        fileSize: file.size,
        format: analysis.format,
        duration: analysis.duration,
        syntheticProbability: analysis.syntheticProbability,
        analysisPerformed: analysis.analysisPerformed,
        analysisUnavailable: analysis.analysisUnavailable,
        detectedAnomalies: analysis.detectedAnomalies,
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
        scan_type: 'audio',
        input_summary: `Audio: ${file.name} (${(file.size / 1024).toFixed(1)} KB, ${analysis.format})`,
        input_hash: inputHash,
        raw_input: { fileName: file.name, fileSize: file.size, mimeType: input.mimeType, format: analysis.format, duration: analysis.duration },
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
