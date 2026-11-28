import { Router, Request, Response } from 'express';
import { authenticateJWT } from '../middleware/auth';
import { runAIAnalysis } from '../services/aiService';
import { getOne } from '../config/db';
import { recordAuditLog } from '../middleware/auditLogger';

const router = Router();
router.use(authenticateJWT);

router.post('/analyze', async (req: Request, res: Response): Promise<void> => {
  try {
    const { vulnerabilityId, customPrompt, focusArea } = req.body;

    let vulnerabilityName = '';
    let cwe = '';
    let affectedComponent = '';
    let evidenceSnippet = '';

    if (vulnerabilityId) {
      const vuln = await getOne<{
        name: string;
        cwe: string;
        affected_component: string;
        description: string;
        reproduction_steps: string;
      }>('SELECT name, cwe, affected_component, description, reproduction_steps FROM vulnerabilities WHERE id = ?', [vulnerabilityId]);

      if (vuln) {
        vulnerabilityName = vuln.name;
        cwe = vuln.cwe;
        affectedComponent = vuln.affected_component;
        evidenceSnippet = vuln.description;
      }
    }

    const result = await runAIAnalysis({
      vulnerabilityId,
      vulnerabilityName,
      cwe,
      affectedComponent,
      evidenceSnippet,
      customPrompt,
      focusArea
    });

    await recordAuditLog(
      req,
      'AI_ANALYSIS_REQUEST',
      'ai',
      vulnerabilityId || 'custom_query',
      `Focus: ${focusArea || 'comprehensive'}; Provider: ${result.provider || 'none'}`
    );

    res.json({ success: true, ...result });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
