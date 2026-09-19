import { NextRequest, NextResponse } from 'next/server';
import { analyzeFile, isAllowedMimeType, MAX_FILE_SIZE, getFileType, FileInput } from '@/lib/analysis/file';
import { computeRisk, factorsToEvidence, actionsForRisk, standardLimitations, computeConfidence } from '@/lib/risk-engine';
import { ScanResult, severityFromBand } from '@/lib/types';
import { runLLM, isLLMConfigured, IGRIS_SYSTEM_PROMPT } from '@/lib/llm';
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

    let llmReasoning: string | undefined;
    const llmReady = isLLMConfigured();
    if (llmReady) {
      try {
        const userPrompt = `Analyze this uploaded file:

FILE: ${file.name}
SIZE: ${file.size} bytes
TYPE: ${analysis.fileType} (${effectiveMime})
TEXT EXTRACTION LENGTH: ${extractedText.length} characters

EXTRACTED TEXT CONTENT (first 2000 chars):
${extractedText.slice(0, 2000) || '(no text content extracted — possibly a binary/image file, or extraction not supported for this format)'}

DETERMINISTIC EVIDENCE:
${analysis.factors.filter((f) => f.weight > 0).map((f) => `- [${f.category}] ${f.label}: ${f.detail} (+${f.weight})`).join('\n') || '- No specific indicators detected in extracted content'}

DETECTED PATTERNS:
${analysis.detectedPatterns.map((p) => `- ${p}`).join('\n') || '- None'}

RISK SCORE: ${risk.score}/100 (${risk.band})
VERDICT FROM DETERMINISTIC ANALYSIS: ${risk.verdict}

EXTERNAL INTELLIGENCE STATUS:
- Antivirus engine: NOT CONNECTED
- Sandbox detonation: NOT PERFORMED
- File was analyzed statically — NOT executed
- No malware database is configured

IMPORTANT: If no text was extracted and no indicators were found, state that the analysis is limited by the extraction capabilities — do NOT claim the file is safe. "No indicators detected" does NOT mean "safe."`;
        llmReasoning = await runLLM(IGRIS_SYSTEM_PROMPT, [{ role: 'user', content: userPrompt }], { maxTokens: 1000 });
      } catch {
        llmReasoning = undefined;
      }
    }

    const threatCategory = analysis.indicators.some((i) => i.type === 'macro_indicator')
      ? 'document_malware'
      : analysis.indicators.some((i) => i.type === 'banking_details')
        ? 'fake_invoice_fraud'
        : analysis.indicators.some((i) => i.type === 'financial_content')
          ? 'financial_fraud'
          : analysis.indicators.some((i) => i.type === 'embedded_url')
            ? 'phishing_document'
            : 'suspicious_file';

    const evidenceCount = analysis.factors.filter((f) => f.weight > 0).length;
    const confidence = computeConfidence(evidenceCount, 'file', llmReady, false);
    const analysisCompletedAt = new Date().toISOString();

    const result: ScanResult = {
      scanType: 'file',
      verdict: risk.verdict,
      verdictLabel: risk.verdictLabel,
      riskScore: risk.score,
      riskBand: risk.band,
      threatCategory,
      confidence,
      severity: severityFromBand(risk.band),
      evidence: factorsToEvidence(risk.factors),
      indicators: analysis.indicators,
      explanation: llmReasoning || `Static file analysis identified ${evidenceCount} risk factor(s) in ${extractedText.length > 0 ? 'the extracted text content' : 'the file metadata'}. ${extractedText.length === 0 ? 'Text extraction yielded no content for this format — analysis is limited to filename and metadata. ' : ''}No antivirus engine or sandbox is connected — the file was analyzed statically without execution. Absence of indicators does not guarantee the file is safe.`,
      recommendedActions: actionsForRisk(risk.verdict, 'file', threatCategory),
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
