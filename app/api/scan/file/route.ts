import { NextRequest, NextResponse } from 'next/server';
import { analyzeFile, deriveFileThreatCategory, isAllowedMimeType, MAX_FILE_SIZE, FileInput } from '@/lib/analysis/file';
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
    const formData = await req.formData();
    const file = formData.get('file') as File | null;

    if (!file) {
      return NextResponse.json({ error: 'No file provided.' }, { status: 400 });
    }

    if (file.size > MAX_FILE_SIZE) {
      return NextResponse.json(
        { error: `File too large. Maximum size is ${MAX_FILE_SIZE / (1024 * 1024)} MB.` },
        { status: 413 },
      );
    }

    const fileExt = '.' + (file.name.split('.').pop() || '').toLowerCase();
    const extMimeMap: Record<string, string> = {
      '.pdf': 'application/pdf',
      '.doc': 'application/msword',
      '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      '.xls': 'application/vnd.ms-excel',
      '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      '.txt': 'text/plain',
      '.csv': 'text/csv',
      '.png': 'image/png',
      '.jpg': 'image/jpeg',
      '.jpeg': 'image/jpeg',
      '.gif': 'image/gif',
      '.webp': 'image/webp',
    };

    const effectiveMime = file.type || extMimeMap[fileExt] || '';
    if (!isAllowedMimeType(effectiveMime)) {
      return NextResponse.json(
        { error: `Unsupported file type: ${effectiveMime || fileExt}. Supported: PDF, DOC/DOCX, XLS/XLSX, TXT/CSV, PNG/JPEG/GIF/WebP.` },
        { status: 415 },
      );
    }

    const arrayBuffer = await file.arrayBuffer();
    let extractedText = '';

    if (effectiveMime.startsWith('text/')) {
      extractedText = new TextDecoder().decode(arrayBuffer);
    } else if (effectiveMime === 'application/pdf') {
      const raw = new TextDecoder('latin1').decode(arrayBuffer);
      const textMatches = raw.match(/\(([^)]+)\)/g);
      if (textMatches) {
        extractedText = textMatches
          .map((m) => m.slice(1, -1))
          .join(' ')
          .replace(/\\[nr]/g, '\n')
          .slice(0, 8000);
      }
      const uriMatches = raw.match(/\/URI\s*\(([^)]+)\)/g);
      if (uriMatches) {
        extractedText += '\n\nExtracted URLs:\n' + uriMatches.map((m) => m.match(/\(([^)]+)\)/)?.[1] || '').join('\n');
      }
    } else if (fileExt === '.docx' || effectiveMime.includes('wordprocessingml')) {
      const raw = new TextDecoder('latin1').decode(arrayBuffer);
      const textMatches = raw.match(/<w:t[^>]*>([^<]+)<\/w:t>/g);
      if (textMatches) {
        extractedText = textMatches
          .map((m) => m.replace(/<[^>]+>/g, ''))
          .join(' ')
          .slice(0, 8000);
      }
    } else if (fileExt === '.xlsx' || effectiveMime.includes('spreadsheet')) {
      const raw = new TextDecoder('latin1').decode(arrayBuffer);
      const textMatches = raw.match(/<t[^>]*>([^<]+)<\/t>/g);
      if (textMatches) {
        extractedText = textMatches
          .map((m) => m.replace(/<[^>]+>/g, ''))
          .join(' ')
          .slice(0, 8000);
      }
    }

    const input: FileInput = {
      fileName: file.name,
      fileSize: file.size,
      mimeType: effectiveMime,
      extractedText,
    };

    const analysis = analyzeFile(input);
    const risk = computeRisk(analysis.factors, 'file');
    const inputHash = crypto.createHash('sha256').update(Buffer.from(arrayBuffer)).digest('hex').slice(0, 16);
    const threatCategory = deriveFileThreatCategory(analysis);

    let llmParsed: ReturnType<typeof parseScanLLMResponse> | undefined;
    let llmReasoning: string | undefined;
    const llmReady = isLLMConfigured();
    if (llmReady) {
      try {
        const evidenceLines = analysis.factors.filter((f) => f.weight > 0).map((f) => `- [${f.category}] ${f.label}: ${f.detail} (+${f.weight})`).join('\n') || '- No specific indicators detected in extracted content';
        const contextLines = `FILE: ${file.name}\nSIZE: ${file.size} bytes\nTYPE: ${analysis.fileType} (${effectiveMime})\nTEXT EXTRACTION LENGTH: ${extractedText.length} characters\nDETECTED PATTERNS: ${analysis.detectedPatterns.join('; ') || 'none'}`;
        const userPrompt = buildGenericUserPrompt({
          artifactLabel: 'uploaded file',
          evidenceLines,
          contextLines,
          riskScore: risk.score,
          riskBand: risk.band,
          preliminaryVerdict: risk.verdict,
          externalStatusLines: '- Antivirus engine: NOT CONNECTED\n- Sandbox detonation: NOT PERFORMED (file was analyzed statically only, never executed)\n- Hash/reputation database: NOT CHECKED\n- No malware database is configured',
          untrustedContent: extractedText.slice(0, 2000) || '(no text content extracted — possibly a binary/image file, or extraction not supported for this format)',
          extraInstruction: 'If no text was extracted and no indicators were found, say the analysis is limited by extraction capability — do NOT claim the file is safe. "No indicators detected" is not the same as "verified safe."',
        });
        const raw = await runLLM(buildGenericSystemPrompt('uploaded file'), [{ role: 'user', content: userPrompt }], { maxTokens: 1000 });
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
    let confidence = computeConfidence(evidenceCount, 'file', llmReady, false, {
      strongSignalCount: analysis.evidenceQuality.strongSignalCount,
      weakSignalCount: analysis.evidenceQuality.weakSignalCount,
      llmAgreement: llmParsed?.agreement,
    });
    if (reconciliation.confidenceCap !== undefined) confidence = Math.min(confidence, reconciliation.confidenceCap);
    if (extractedText.length === 0) confidence = Math.min(confidence, 0.6);

    const analysisCompletedAt = new Date().toISOString();

    const fallbackParts: string[] = [`Static file analysis identified ${evidenceCount} risk factor(s) in ${extractedText.length > 0 ? 'the extracted text content' : 'the file metadata'}.`];
    if (extractedText.length === 0) fallbackParts.push('Text extraction yielded no content for this format — analysis is limited to filename and metadata.');
    fallbackParts.push('No antivirus engine or sandbox is connected — the file was analyzed statically without execution. Absence of indicators does not guarantee the file is safe.');
    if (reconciliation.reconciliationNote) fallbackParts.push(reconciliation.reconciliationNote);

    const result: ScanResult = {
      scanType: 'file',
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
      recommendedActions: actionsForRisk(finalVerdict, 'file', threatCategory),
      limitations: standardLimitations('file'),
      llmReasoning,
      metadata: {
        fileName: file.name,
        fileSize: file.size,
        fileType: analysis.fileType,
        mimeType: effectiveMime,
        extractedTextLength: extractedText.length,
        urlCount: analysis.extractedUrls.length,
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
        scan_type: 'file',
        input_summary: `File: ${file.name} (${analysis.fileType}, ${(file.size / 1024).toFixed(1)} KB)`,
        input_hash: inputHash,
        raw_input: { fileName: file.name, fileSize: file.size, mimeType: effectiveMime, fileType: analysis.fileType, extractedText: extractedText.slice(0, 3000) },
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
