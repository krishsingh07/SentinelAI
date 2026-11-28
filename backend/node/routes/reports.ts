import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { query, getOne, execute } from '../config/db';
import { authenticateJWT } from '../middleware/auth';
import { validateBody } from '../middleware/validation';
import { recordAuditLog } from '../middleware/auditLogger';

const router = Router();
router.use(authenticateJWT);

const createReportSchema = z.object({
  title: z.string().min(3),
  targetId: z.string(),
  author: z.string().optional()
});

router.get('/', async (req: Request, res: Response): Promise<void> => {
  try {
    const reports = await query(`
      SELECT r.*, t.url as target_url
      FROM reports r
      JOIN targets t ON r.target_id = t.id
      ORDER BY r.created_at DESC
    `);

    const formatted = reports.map((r) => ({
      id: r.id,
      title: r.title,
      targetId: r.target_id,
      targetName: r.target_name,
      targetUrl: r.target_url,
      author: r.author,
      assessmentDate: r.assessment_date,
      status: r.status,
      summary: r.summary_json ? JSON.parse(r.summary_json) : {},
      createdAt: r.created_at
    }));

    res.json({ success: true, data: formatted });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/', validateBody(createReportSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const { title, targetId, author } = req.body;
    const target = await getOne<{ id: string; name: string; url: string }>('SELECT id, name, url FROM targets WHERE id = ?', [targetId]);
    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const vulns = await query('SELECT * FROM vulnerabilities WHERE target_id = ?', [target.id]);

    const critical = vulns.filter((v) => v.severity === 'critical').length;
    const high = vulns.filter((v) => v.severity === 'high').length;
    const medium = vulns.filter((v) => v.severity === 'medium').length;
    const low = vulns.filter((v) => v.severity === 'low').length;
    const info = vulns.filter((v) => v.severity === 'informational').length;

    const penalty = (critical * 20) + (high * 10) + (medium * 5) + (low * 2);
    const overallScore = Math.max(15, 100 - penalty);

    const summary = {
      totalVulnerabilities: vulns.length,
      critical,
      high,
      medium,
      low,
      info,
      overallScore,
      executiveSummary: `SentinelAI security assessment of ${target.name} (${target.url}) completed on ${new Date().toLocaleDateString()}. Total of ${vulns.length} vulnerabilities identified across network headers, cryptographic baselines, and application components. Immediate remediation required for high and critical findings.`,
      scope: [target.url, `${target.url}/api/*`, `${target.url}/login`]
    };

    const id = `rep-${Date.now().toString().slice(-5)}`;
    const today = new Date().toISOString().split('T')[0];
    const now = new Date().toISOString().replace('T', ' ').substring(0, 16);

    await execute(
      `INSERT INTO reports (id, title, target_id, target_name, author, assessment_date, status, summary_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        title,
        target.id,
        target.name,
        author || req.user!.name,
        today,
        'ready',
        JSON.stringify(summary),
        now
      ]
    );

    await recordAuditLog(req, 'REPORT_GENERATED', 'reports', id, `Generated report: ${title}`);

    const created = await getOne('SELECT * FROM reports WHERE id = ?', [id]);
    res.status(201).json({
      success: true,
      data: {
        ...created,
        summary
      }
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.delete('/:id', async (req: Request, res: Response): Promise<void> => {
  try {
    await execute('DELETE FROM reports WHERE id = ?', [req.params.id]);
    await recordAuditLog(req, 'REPORT_DELETED', 'reports', req.params.id, 'Report removed');
    res.json({ success: true, message: 'Report deleted.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
