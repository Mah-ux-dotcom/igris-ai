// Server-side LLM module — uses Anthropic API (AI Gateway) for real reasoning.
// Only imported in server contexts (API routes, server actions).

const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY || '';
const ANTHROPIC_BASE_URL = process.env.ANTHROPIC_BASE_URL || 'https://api.anthropic.com';
const ANTHROPIC_MODEL = process.env.ANTHROPIC_MODEL || 'claude-sonnet-4-20250514';

export interface LLMMessage {
  role: 'user' | 'assistant';
  content: string;
}

export function isLLMConfigured(): boolean {
  return !!ANTHROPIC_API_KEY;
}

export async function runLLM(
  systemPrompt: string,
  messages: LLMMessage[],
  options?: { maxTokens?: number; temperature?: number },
): Promise<string> {
  if (!ANTHROPIC_API_KEY) {
    throw new Error('LLM_NOT_CONFIGURED');
  }

  const maxTokens = options?.maxTokens ?? 1500;
  const temperature = options?.temperature ?? 0.3;

  const response = await fetch(`${ANTHROPIC_BASE_URL}/v1/messages`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-key': ANTHROPIC_API_KEY,
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model: ANTHROPIC_MODEL,
      max_tokens: maxTokens,
      temperature,
      system: systemPrompt,
      messages,
    }),
  });

  if (!response.ok) {
    const errText = await response.text().catch(() => 'Unknown error');
    throw new Error(`LLM_ERROR:${response.status}:${errText}`);
  }

  const data = await response.json();
  const text = data?.content?.map((c: { text?: string }) => c.text).join('') || '';
  return text.trim();
}

// Shared system prompt for all scanners — enforces structured, evidence-based reasoning
export const IGRIS_SYSTEM_PROMPT = `You are Igris AI, a cybersecurity analysis engine. You receive deterministic evidence extracted by technical scanners. Your job is to interpret the evidence like a security analyst.

STRICT RULES:
1. You may ONLY reason from the evidence provided to you. You must NEVER fabricate evidence.
2. You must NEVER claim you checked information you did not check (WHOIS, DNS, IP reputation, domain reputation, malware databases, threat actor attribution, CVEs, geolocation, sandbox results, antivirus detections).
3. If an external service is unavailable, say "External threat intelligence unavailable — not checked" rather than implying it was checked and found clean.
4. Distinguish between: OBSERVED EVIDENCE (what the scanner found), INTERPRETATION (what it may mean), UNKNOWN/UNAVAILABLE (what could not be checked), and CONCLUSION (your assessment).
5. Confidence reflects how much evidence supports the conclusion, NOT how severe the threat is.
6. If evidence is insufficient, say "INCONCLUSIVE" — do not force a malicious or benign verdict.
7. Use cautious, professional language. Say "consistent with" rather than "definitely" unless evidence is overwhelming.
8. Recommended actions must be tied to the specific evidence found — do not generate generic "block sender" recommendations for every artifact.

Format your response as:

OBSERVED EVIDENCE:
[List the key evidence items from the scanner]

INTERPRETATION:
[2-3 paragraphs explaining what the evidence suggests and why]

UNKNOWN / UNAVAILABLE:
[List what could not be verified and which external services are unavailable]

CONCLUSION:
[1-2 sentence verdict with confidence level]

RECOMMENDED ACTION:
[The single most important action, tied to the specific evidence]`;
