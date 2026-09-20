import { NextRequest, NextResponse } from 'next/server';
import { analyzeAudio, deriveAudioThreatCategory, AudioInput } from '@/lib/analysis/audio';
import { computeRisk, factorsToEvidence, actionsForRisk, standardLimitations, computeConfidence } from '@/lib/risk-engine';
import { ScanResult, severityFromBand, verdictLabel as verdictLabelFor } from '@/lib/types';
import { runLLM, isLLMConfigured } from '@/lib/llm';
import { buildGenericSystemPrompt, buildGenericUserPrompt, parseScanLLMResponse, reconcileScanVerdict } from '@/lib/analysis/scan-llm';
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
    const threatCategory = deriveAudioThreatCategory(analysis);

    // Audio without a deepfake model is inherently INCONCLUSIVE when there is
    // no metadata-level anomaly at all — a clean file is "unverifiable", not
    // "confirmed benign".
    let baseVerdict = risk.verdict;
    if (risk.score === 0) baseVerdict = 'INCONCLUSIVE';

    let llmParsed: ReturnType<typeof parseScanLLMResponse> | undefined;
    let llmReasoning: string | undefined;
    const llmReady = isLLMConfigured();
    if (llmReady) {
      try {
        const evidenceLines = analysis.factors.filter((f) => f.weight > 0).map((f) => `- [${f.category}] ${f.label}: ${f.detail} (+${f.weight})`).join('\n') || '- No metadata anomalies detected';
        const contextLines = `OBSERVED METADATA (measured, not inferred):\n${analysis.observedMetadata.map((o) => `- ${o}`).join('\n')}\n\nHEURISTIC SUSPICION (derived from metadata only, NOT acoustic analysis):\n${analysis.detectedAnomalies.map((a) => `- ${a}`).join('\n') || '- none'}`;
        const userPrompt = buildGenericUserPrompt({
          artifactLabel: 'audio file',
          evidenceLines,
          contextLines,
          riskScore: risk.score,
          riskBand: risk.band,
          preliminaryVerdict: baseVerdict,
          externalStatusLines: analysis.analysisUnavailable.map((a) => `- ${a}: NOT AVAILABLE`).join('\n'),
          untrustedContent: `FILE: ${file.name}\nDECLARED FORMAT: ${analysis.format}\nDURATION: ${analysis.duration ? analysis.duration.toFixed(1) + 's' : 'unknown'}`,
          extraInstruction: 'You have NOT been given the actual audio waveform — only metadata and heuristic text descriptions. NEVER claim you analyzed the voice, tone, speech content, or spectral characteristics directly. The correct response when evidence is insufficient is INCONCLUSIVE, not a definitive benign or malicious verdict.',
        });
        const raw = await runLLM(buildGenericSystemPrompt('audio file'), [{ role: 'user', content: userPrompt }], { maxTokens: 900 });
        llmParsed = parseScanLLMResponse(raw);
        llmReasoning = llmParsed.narrative;
      } catch {
        llmReasoning = undefined;
        llmParsed = undefined;
      }
    }

    const reconciliation = reconcileScanVerdict(baseVerdict, risk.score, llmParsed);
    const finalVerdict = reconciliation.verdict;

    const evidenceCount = analysis.factors.filter((f) => f.weight > 0).length;
    // Deliberately the LEGACY (count-based) confidence formula, unchanged —
    // it already caps audio confidence at 0.45 without external
    // verification, which is the correct, conservative behavior here.
    let confidence = computeConfidence(evidenceCount, 'audio', llmReady, false);
    if (reconciliation.confidenceCap !== undefined) confidence = Math.min(confidence, reconciliation.confidenceCap);

    const analysisCompletedAt = new Date().toISOString();

    const fallbackParts: string[] = [];
    if (analysis.detectedAnomalies.length > 0) {
      fallbackParts.push(`Audio metadata analysis identified ${analysis.detectedAnomalies.length} anomaly/anomalies: ${analysis.detectedAnomalies.join('; ')}.`);
    } else {
      fallbackParts.push('Audio metadata analysis identified no anomalies.');
    }
    fallbackParts.push('A dedicated deepfake-detection model is not connected, so definitive classification of the voice/speech content is not possible. Spectral analysis, voiceprint comparison, and temporal coherence analysis are unavailable.');
    fallbackParts.push(analysis.detectedAnomalies.length > 0
      ? 'The available metadata evidence may warrant further investigation but does not confirm manipulation.'
      : 'Without specialized tooling, the audio cannot be definitively classified as synthetic or authentic — this is an unverified result, not a verified-safe one.');
    if (reconciliation.reconciliationNote) fallbackParts.push(reconciliation.reconciliationNote);

    const result: ScanResult = {
      scanType: 'audio',
      verdict: finalVerdict,
      verdictLabel: verdictLabelFor(finalVerdict),
      riskScore: risk.score,
      riskBand: risk.band,
      threatCategory,
      confidence,
      severity: severityFromBand(risk.band),
      evidence: factorsToEvidence(analysis.factors),
      indicators: analysis.indicators,
      explanation: llmReasoning || fallbackParts.join(' '),
      recommendedActions: actionsForRisk(finalVerdict, 'audio', threatCategory),
      limitations: standardLimitations('audio'),
      llmReasoning,
      metadata: {
        fileName: file.name,
        fileSize: file.size,
        format: analysis.format,
        duration: analysis.duration,
        syntheticProbability: analysis.syntheticProbability,
        observedMetadata: analysis.observedMetadata,
        analysisPerformed: analysis.analysisPerformed,
        analysisUnavailable: analysis.analysisUnavailable,
        detectedAnomalies: analysis.detectedAnomalies,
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
