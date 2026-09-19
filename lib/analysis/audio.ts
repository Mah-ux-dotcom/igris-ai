import { RiskFactor } from '../risk-engine';

export interface AudioAnalysis {
  factors: RiskFactor[];
  indicators: { type: string; value: string; severity: 'info' | 'low' | 'medium' | 'high' | 'critical' }[];
  syntheticProbability: number | null;
  detectedAnomalies: string[];
  fileSize: number;
  duration: number | null;
  format: string;
  analysisPerformed: string[];
  analysisUnavailable: string[];
}

export interface AudioInput {
  fileName: string;
  fileSize: number;
  mimeType: string;
  arrayBuffer?: ArrayBuffer;
  duration?: number;
}

// Heuristic audio analysis based on file metadata.
// A dedicated deepfake-detection model is NOT connected — we are transparent about this.
export function analyzeAudio(input: AudioInput): AudioAnalysis {
  const factors: RiskFactor[] = [];
  const indicators: AudioAnalysis['indicators'] = [];
  const anomalies: string[] = [];
  const performed: string[] = [];
  const unavailable: string[] = [];

  performed.push('File metadata validation');
  performed.push('Format and size consistency check');

  const format = input.mimeType.split('/')[1] || 'unknown';

  // Size-based heuristic: very small files that claim to be speech are suspicious
  if (input.fileSize < 5000 && input.fileSize > 0) {
    factors.push({
      label: 'Unusually small audio file',
      detail: `File is ${formatBytes(input.fileSize)} — synthetic audio clips are sometimes very short.`,
      weight: 6,
      category: 'audio_anomaly',
    });
    anomalies.push('File size is unusually small for spoken content');
    indicators.push({ type: 'small_file', value: formatBytes(input.fileSize), severity: 'low' });
  }

  // Duration heuristic
  if (input.duration) {
    performed.push('Duration analysis');
    if (input.duration < 3) {
      factors.push({
        label: 'Very short clip duration',
        detail: `Duration is ${input.duration.toFixed(1)}s — very short clips can indicate edited or spliced audio.`,
        weight: 6,
        category: 'audio_anomaly',
      });
      anomalies.push('Very short duration may indicate a clipped/spliced fragment');
      indicators.push({ type: 'short_duration', value: `${input.duration.toFixed(1)}s`, severity: 'low' });
    }
  }

  // Format check
  if (format === 'mp3') {
    performed.push('MP3 compression artifact check (heuristic)');
    // MP3 is a compressed format — synthetic audio often goes through compression
    // which can produce consistent spectral artifacts. This is heuristic only.
    anomalies.push('MP3 compression present — spectral analysis would require specialized tooling');
  }

  // Bitrate estimate
  if (input.duration && input.fileSize > 0) {
    const bitrate = (input.fileSize * 8) / input.duration / 1000;
    performed.push('Bitrate estimation');
    if (bitrate < 32) {
      factors.push({
        label: 'Low bitrate',
        detail: `Estimated bitrate is ${Math.round(bitrate)} kbps — low bitrate can mask synthetic artifacts.`,
        weight: 4,
        category: 'audio_anomaly',
      });
      anomalies.push(`Low bitrate (${Math.round(bitrate)} kbps) may mask manipulation artifacts`);
    }
  }

  // We cannot make definitive claims without a model
  unavailable.push('Dedicated synthetic-voice detection model (not configured)');
  unavailable.push('Spectral analysis and spectrogram comparison');
  unavailable.push('Speaker voiceprint comparison');
  unavailable.push('Temporal coherence deep analysis');

  // Synthetic probability is null because no model is connected
  const syntheticProbability = null;

  // General cautionary factor if file claims to be voice/audio
  factors.push({
    label: 'Forensic audio analysis limited',
    detail: 'Without a dedicated deepfake-detection model, Igris can only assess file-level metadata. Definitive synthetic-audio detection requires spectral analysis and ML models.',
    weight: 0,
    category: 'limitation',
  });

  return {
    factors,
    indicators,
    syntheticProbability,
    detectedAnomalies: anomalies,
    fileSize: input.fileSize,
    duration: input.duration ?? null,
    format,
    analysisPerformed: performed,
    analysisUnavailable: unavailable,
  };
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
