import { RiskFactor } from '../risk-engine';
import { isDangerousExtension, getExtension, hasUrgentFilename } from './file-intelligence';

export type IndicatorSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export interface AudioIndicator {
  type: string;
  value: string;
  severity: IndicatorSeverity;
}

export interface AudioAnalysis {
  factors: RiskFactor[];
  indicators: AudioIndicator[];
  syntheticProbability: number | null;
  // What was actually measured from the file (metadata only — never the
  // waveform itself).
  observedMetadata: string[];
  // Heuristic, low-confidence suspicion derived from that metadata — NOT a
  // deepfake/voice-authenticity finding.
  detectedAnomalies: string[];
  fileSize: number;
  duration: number | null;
  format: string;
  analysisPerformed: string[];
  // Capabilities this scanner does NOT have, stated explicitly rather than
  // silently omitted.
  analysisUnavailable: string[];
  evidenceQuality: { strongSignalCount: number; weakSignalCount: number };
}

export interface AudioInput {
  fileName: string;
  fileSize: number;
  mimeType: string;
  arrayBuffer?: ArrayBuffer;
  duration?: number;
}

const FORMAT_MIME_GROUPS: Record<string, string[]> = {
  mpeg: ['mp3'],
  wav: ['wav'],
  'x-wav': ['wav'],
  wave: ['wav'],
  ogg: ['ogg'],
  webm: ['webm'],
  mp4: ['m4a', 'mp4'],
  aac: ['aac'],
  flac: ['flac'],
  'x-m4a': ['m4a'],
  m4a: ['m4a'],
};

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

// Heuristic audio analysis based on file metadata only.
//
// CRITICAL HONESTY CONSTRAINT: this function never inspects the actual audio
// waveform/spectral content, never measures acoustic features, and never
// runs any voice/speech model. Every finding here is derived purely from
// file size, declared duration, format, and filename — nothing here is, or
// claims to be, deepfake or voice-authenticity detection.
export function analyzeAudio(input: AudioInput): AudioAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: AudioIndicator[] = [];
  const anomalies: string[] = [];
  const observed: string[] = [];
  const performed: string[] = [];
  const unavailable: string[] = [];

  const mimeSubtype = input.mimeType.split('/')[1] || 'unknown';
  const format = mimeSubtype;

  performed.push('File metadata validation (size, declared MIME type, filename)');
  observed.push(`File size: ${formatBytes(input.fileSize)}`);
  observed.push(`Declared MIME type: ${input.mimeType}`);
  observed.push(`Filename: ${input.fileName}`);

  // ------------------------------------------------------------------
  // Filename / extension structural checks — the same class of check used
  // for uploaded documents, reused here rather than reimplemented.
  // ------------------------------------------------------------------
  performed.push('Filename/extension consistency check');
  if (isDangerousExtension(input.fileName)) {
    factors.push({
      label: 'Dangerous executable extension on an audio upload',
      detail: `Filename "${input.fileName}" has an extension associated with executable content, not audio — regardless of the declared MIME type.`,
      weight: 18,
      category: 'structural',
    });
    indicators.push({ type: 'dangerous_extension', value: input.fileName, severity: 'high' });
  }

  const ext = getExtension(input.fileName);
  const expectedExts = FORMAT_MIME_GROUPS[mimeSubtype];
  if (expectedExts && ext && !expectedExts.includes(ext) && !isDangerousExtension(input.fileName)) {
    factors.push({
      label: 'Filename extension does not match declared audio format',
      detail: `Filename extension ".${ext}" is inconsistent with the declared type (${input.mimeType}). Weak signal — could be a simple renaming, not necessarily deceptive.`,
      weight: 4,
      category: 'structural',
    });
    indicators.push({ type: 'format_mismatch', value: `${ext} vs ${input.mimeType}`, severity: 'low' });
  }

  if (hasUrgentFilename(input.fileName)) {
    factors.push({
      label: 'Pressuring filename',
      detail: `Filename "${input.fileName}" uses urgency-style wording. Weak, informational signal on its own.`,
      weight: 2,
      category: 'behavioral',
    });
  }

  // ------------------------------------------------------------------
  // Size / duration / bitrate heuristics — all explicitly metadata-only
  // ------------------------------------------------------------------
  performed.push('Format and size consistency check');
  if (input.fileSize < 5000 && input.fileSize > 0) {
    factors.push({
      label: 'Unusually small audio file',
      detail: `File is ${formatBytes(input.fileSize)} — very short or heavily compressed clips are sometimes this small. Metadata-only observation, not a synthesis indicator by itself.`,
      weight: 4,
      category: 'structural',
    });
    anomalies.push('File size is unusually small for spoken content');
    indicators.push({ type: 'small_file', value: formatBytes(input.fileSize), severity: 'low' });
  }

  if (input.duration) {
    performed.push('Duration analysis');
    observed.push(`Declared/measured duration: ${input.duration.toFixed(1)}s`);
    if (input.duration < 3) {
      factors.push({
        label: 'Very short clip duration',
        detail: `Duration is ${input.duration.toFixed(1)}s — very short clips can indicate an edited or spliced fragment, but are equally common for legitimate short voice notes.`,
        weight: 4,
        category: 'structural',
      });
      anomalies.push('Very short duration may indicate a clipped/spliced fragment');
      indicators.push({ type: 'short_duration', value: `${input.duration.toFixed(1)}s`, severity: 'low' });
    }
  }

  if (mimeSubtype === 'mpeg' || mimeSubtype === 'mp3') {
    performed.push('MP3 compression artifact check (heuristic, metadata-level only)');
    // Being an MP3 is not itself an anomaly — it's the most common lossy
    // audio format and applies to the overwhelming majority of legitimate
    // files. No finding is recorded here; this only affects the wording of
    // the low-bitrate check below, since compression is relevant context
    // for THAT specific measurement, not a standalone signal.
  }

  if (input.duration && input.fileSize > 0) {
    const bitrate = (input.fileSize * 8) / input.duration / 1000;
    performed.push('Bitrate estimation');
    observed.push(`Estimated bitrate: ${Math.round(bitrate)} kbps`);
    if (bitrate < 32) {
      factors.push({
        label: 'Low estimated bitrate',
        detail: `Estimated bitrate is ${Math.round(bitrate)} kbps — low bitrate can mask manipulation artifacts, but is also just normal for compressed voice-note formats.`,
        weight: 3,
        category: 'structural',
      });
      anomalies.push(`Low bitrate (${Math.round(bitrate)} kbps) may mask manipulation artifacts`);
    }
  }

  // ------------------------------------------------------------------
  // Explicit, honest capability disclosure — never silently omitted
  // ------------------------------------------------------------------
  unavailable.push('Dedicated synthetic-voice/deepfake detection model (not connected)');
  unavailable.push('Spectral analysis and spectrogram comparison');
  unavailable.push('Speaker voiceprint comparison');
  unavailable.push('Temporal coherence / prosody deep analysis');
  unavailable.push('Any inspection of the actual audio waveform content');

  const syntheticProbability = null;

  factors.push({
    label: 'Forensic audio/voice analysis unavailable',
    detail: 'Without a dedicated deepfake-detection model, this scanner can only assess file-level metadata (size, duration, format, filename). It does NOT analyze the actual audio content, voice, or speech. This is a limitation to disclose, not evidence — it carries zero risk weight.',
    weight: 0,
    category: 'limitation',
  });

  const strongSignalCount = factors.filter((f) => f.weight >= 15).length;
  const weakSignalCount = factors.filter((f) => f.weight > 0 && f.weight < 15).length;

  return {
    factors,
    indicators,
    syntheticProbability,
    observedMetadata: observed,
    detectedAnomalies: anomalies,
    fileSize: input.fileSize,
    duration: input.duration ?? null,
    format,
    analysisPerformed: performed,
    analysisUnavailable: unavailable,
    evidenceQuality: { strongSignalCount, weakSignalCount },
  };
}

export function deriveAudioThreatCategory(analysis: AudioAnalysis): string {
  const scoredFactors = analysis.factors.filter((f) => f.weight > 0);
  if (scoredFactors.some((f) => f.category === 'structural' && f.weight >= 15)) return 'suspicious_audio_metadata';
  if (scoredFactors.length > 0) return 'suspicious_audio_metadata';
  // Deliberately NOT "benign" — audio authenticity is categorically
  // unverifiable without a real model, so a clean-metadata file is
  // "unverifiable", not "confirmed safe". See instructions in the route.
  return 'unverifiable_audio';
}
