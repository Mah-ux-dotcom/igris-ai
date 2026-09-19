import { describe, it, expect } from 'vitest';
import { analyzeAudio, deriveAudioThreatCategory, AudioInput } from '../audio';
import { computeRisk, computeConfidence } from '../../risk-engine';

function run(input: AudioInput) {
  const analysis = analyzeAudio(input);
  const risk = computeRisk(analysis.factors.filter((f) => f.weight > 0), 'audio');
  const threatCategory = deriveAudioThreatCategory(analysis);
  return { analysis, risk, threatCategory };
}

describe('Benign audio', () => {
  it('a normal-sized, normal-duration voice memo scores zero risk', () => {
    const { risk, analysis } = run({
      fileName: 'voice-memo.mp3',
      fileSize: 480_000,
      mimeType: 'audio/mpeg',
      duration: 30,
    });
    expect(risk.score).toBe(0);
    expect(analysis.detectedAnomalies).toHaveLength(0);
  });

  it('is categorized as unverifiable, not falsely "benign"/"verified safe"', () => {
    const { threatCategory } = run({
      fileName: 'voice-memo.mp3',
      fileSize: 480_000,
      mimeType: 'audio/mpeg',
      duration: 30,
    });
    expect(threatCategory).toBe('unverifiable_audio');
  });

  it('does not become high risk simply because deepfake verification is unavailable', () => {
    const { risk } = run({
      fileName: 'clean-recording.wav',
      fileSize: 2_000_000,
      mimeType: 'audio/wav',
      duration: 60,
    });
    expect(risk.score).toBeLessThan(25);
  });
});

describe('Suspicious metadata/structure', () => {
  it('flags an unusually small + very short clip', () => {
    const { analysis, risk } = run({
      fileName: 'clip.mp3',
      fileSize: 2000,
      mimeType: 'audio/mpeg',
      duration: 1.5,
    });
    expect(analysis.detectedAnomalies.length).toBeGreaterThan(0);
    expect(risk.score).toBeGreaterThan(0);
  });

  it('flags a dangerous extension on an audio upload', () => {
    const { analysis, risk } = run({
      fileName: 'voicemail.mp3.exe',
      fileSize: 50_000,
      mimeType: 'audio/mpeg',
      duration: 10,
    });
    const hit = analysis.factors.find((f) => f.label.includes('Dangerous executable extension'));
    expect(hit).toBeDefined();
    expect(risk.score).toBeGreaterThan(0);
  });
});

describe('Unsupported/malformed audio (no duration available)', () => {
  it('does not crash and does not fabricate a duration-based finding', () => {
    const { analysis, risk } = run({
      fileName: 'unknown.mp3',
      fileSize: 100_000,
      mimeType: 'audio/mpeg',
    });
    expect(analysis.duration).toBeNull();
    expect(risk.score).toBeGreaterThanOrEqual(0);
  });
});

describe('Unavailable deepfake verification is explicitly disclosed', () => {
  const { analysis } = run({
    fileName: 'call.mp3',
    fileSize: 300_000,
    mimeType: 'audio/mpeg',
    duration: 20,
  });

  it('lists specific unavailable capabilities rather than staying silent', () => {
    expect(analysis.analysisUnavailable.some((a) => /deepfake/i.test(a))).toBe(true);
    expect(analysis.analysisUnavailable.some((a) => /spectral/i.test(a))).toBe(true);
    expect(analysis.analysisUnavailable.some((a) => /voiceprint/i.test(a))).toBe(true);
  });

  it('never claims to have inspected actual audio/waveform content', () => {
    // Factors in the 'limitation' category are disclosures of what was NOT
    // done, so they're expected to mention voice/speech/spectral analysis
    // by name while explicitly saying it wasn't performed. Any OTHER
    // factor claiming to have measured voice/speech/spectral content would
    // be a genuine violation of the no-fabrication rule.
    const suspiciousClaims = analysis.factors.filter(
      (f) => f.category !== 'limitation' && /voice|speech|spectral|waveform/i.test(`${f.label} ${f.detail}`),
    );
    expect(suspiciousClaims).toHaveLength(0);
  });

  it('the limitation factor itself carries zero risk weight', () => {
    const limitationFactor = analysis.factors.find((f) => f.category === 'limitation');
    expect(limitationFactor?.weight).toBe(0);
  });
});

describe('Confidence/limitation behavior', () => {
  it('confidence stays capped even with clean metadata (legacy audio formula)', () => {
    const conf = computeConfidence(0, 'audio', true, false);
    expect(conf).toBeLessThanOrEqual(0.45);
  });
});
