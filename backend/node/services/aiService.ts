import { ENV } from '../config/env';

export interface AIAnalysisRequest {
  vulnerabilityId?: string;
  vulnerabilityName?: string;
  cwe?: string;
  affectedComponent?: string;
  evidenceSnippet?: string;
  customPrompt?: string;
  focusArea?: 'explanation' | 'remediation' | 'false_positive_review' | 'executive_summary' | 'comprehensive';
}

export interface AIAnalysisResponse {
  available: boolean;
  provider?: 'gemini' | 'openai';
  model?: string;
  title?: string;
  simpleExplanation?: string;
  potentialImpact?: string[];
  recommendedRemediation?: string[];
  validationSteps?: string[];
  falsePositiveLikelihood?: 'Low' | 'Medium' | 'High';
  falsePositiveReasoning?: string;
  executiveSummary?: string;
  technicalDetails?: string;
  message?: string;
}

export const runAIAnalysis = async (request: AIAnalysisRequest): Promise<AIAnalysisResponse> => {
  const geminiKey = ENV.GEMINI_API_KEY || process.env.GEMINI_API_KEY;
  const openaiKey = ENV.OPENAI_API_KEY || process.env.OPENAI_API_KEY;

  if (!geminiKey && !openaiKey) {
    return {
      available: false,
      message:
        'AI Security Analysis is currently unconfigured. To enable real server-side LLM vulnerability analysis, set GEMINI_API_KEY or OPENAI_API_KEY in the server environment (.env). SentinelAI does not generate synthetic AI responses when keys are absent.'
    };
  }

  const promptContext = `
You are an expert Application Security Engineer and Principal Penetration Tester auditing a web application.
Evaluate the following security finding or query:
- Finding: ${request.vulnerabilityName || request.customPrompt || 'Web Application Finding'}
- CWE / Category: ${request.cwe || 'Unspecified'}
- Affected Component: ${request.affectedComponent || 'Web Application Endpoint'}
- Evidence Snippet: ${request.evidenceSnippet || 'None provided'}
- Focus Area: ${request.focusArea || 'comprehensive'}

Provide a structured, accurate JSON response strictly matching this JSON schema:
{
  "title": string,
  "simpleExplanation": string (explaining the flaw in plain language without jargon),
  "potentialImpact": string[] (list of 3-4 realistic blast-radius impacts),
  "recommendedRemediation": string[] (list of 3-4 concrete code/config remediation instructions),
  "validationSteps": string[] (list of 2-3 reproduction or verification steps),
  "falsePositiveLikelihood": "Low" | "Medium" | "High",
  "falsePositiveReasoning": string,
  "executiveSummary": string (1-2 sentences for CISO briefing)
}
Return only valid JSON without markdown wrapping if possible.
`;

  // 1. Try Gemini if configured
  if (geminiKey) {
    try {
      const response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${geminiKey}`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            contents: [{ parts: [{ text: promptContext }] }],
            generationConfig: {
              temperature: 0.2,
              responseMimeType: 'application/json'
            }
          })
        }
      );

      if (!response.ok) {
        const errText = await response.text();
        throw new Error(`Gemini API error (HTTP ${response.status}): ${errText}`);
      }

      const data = await response.json();
      const rawText = data?.candidates?.[0]?.content?.parts?.[0]?.text;

      if (!rawText) {
        throw new Error('Gemini API returned empty response');
      }

      const parsed = JSON.parse(rawText);
      return {
        available: true,
        provider: 'gemini',
        model: 'gemini-1.5-flash',
        ...parsed
      };
    } catch (err: any) {
      console.error('[AI Service Error - Gemini]', err.message);
      return {
        available: false,
        message: `Gemini API call failed: ${err.message}`
      };
    }
  }

  // 2. Try OpenAI if configured
  if (openaiKey) {
    try {
      const response = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${openaiKey}`
        },
        body: JSON.stringify({
          model: 'gpt-4o-mini',
          messages: [
            { role: 'system', content: 'You are a cybersecurity vulnerability analysis assistant. Always respond in valid JSON.' },
            { role: 'user', content: promptContext }
          ],
          response_format: { type: 'json_object' },
          temperature: 0.2
        })
      });

      if (!response.ok) {
        const errText = await response.text();
        throw new Error(`OpenAI API error (HTTP ${response.status}): ${errText}`);
      }

      const data = await response.json();
      const rawContent = data.choices?.[0]?.message?.content;
      const parsed = JSON.parse(rawContent);

      return {
        available: true,
        provider: 'openai',
        model: 'gpt-4o-mini',
        ...parsed
      };
    } catch (err: any) {
      console.error('[AI Service Error - OpenAI]', err.message);
      return {
        available: false,
        message: `OpenAI API call failed: ${err.message}`
      };
    }
  }

  return {
    available: false,
    message: 'No LLM provider available.'
  };
};
