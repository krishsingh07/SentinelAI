import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { query, getOne, execute } from '../config/db';
import { authenticateJWT } from '../middleware/auth';
import { validateBody } from '../middleware/validation';
import { recordAuditLog } from '../middleware/auditLogger';

const router = Router();
router.use(authenticateJWT);

const createEvidenceSchema = z.object({
  targetId: z.string(),
  vulnerabilityId: z.string().optional(),
  type: z.enum(['http_log', 'reproduction_script', 'assessment_note', 'screenshot', 'har_file']),
  title: z.string().min(2),
  description: z.string().optional().default(''),
  contentPreview: z.string().min(1),
  filePath: z.string().optional()
});

router.get('/', async (req: Request, res: Response): Promise<void> => {
  try {
    const { targetId, vulnerabilityId, type, search } = req.query;

    let sql = `
      SELECT e.*, t.name as target_name, v.name as vulnerability_name
      FROM evidence e
      JOIN targets t ON e.target_id = t.id
      LEFT JOIN vulnerabilities v ON e.vulnerability_id = v.id
      WHERE 1=1
    `;
    const params: any[] = [];

    if (targetId && targetId !== 'ALL') {
      sql += ' AND e.target_id = ?';
      params.push(targetId);
    }
    if (vulnerabilityId) {
      sql += ' AND e.vulnerability_id = ?';
      params.push(vulnerabilityId);
    }
    if (type && type !== 'ALL') {
      sql += ' AND e.type = ?';
      params.push(type);
    }
    if (search) {
      sql += ' AND (e.title LIKE ? OR e.description LIKE ?)';
      params.push(`%${search}%`, `%${search}%`);
    }

    sql += ' ORDER BY e.timestamp DESC';

    const rows = await query(sql, params);

    const formatted = rows.map((r) => ({
      id: r.id,
      targetId: r.target_id,
      targetName: r.target_name,
      vulnerabilityId: r.vulnerability_id,
      vulnerabilityName: r.vulnerability_name,
      type: r.type,
      title: r.title,
      description: r.description,
      contentPreview: r.content_preview,
      filePath: r.file_path,
      author: r.author,
      timestamp: r.timestamp
    }));

    res.json({ success: true, data: formatted });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/', validateBody(createEvidenceSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const b = req.body;
    const target = await getOne('SELECT id, name FROM targets WHERE id = ?', [b.targetId]);
    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const id = `ev-${Date.now().toString().slice(-5)}`;
    const now = new Date().toISOString().replace('T', ' ').substring(0, 16);

    await execute(
      `INSERT INTO evidence (id, target_id, vulnerability_id, type, title, description, content_preview, file_path, author, timestamp)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        target.id,
        b.vulnerabilityId || null,
        b.type,
        b.title,
        b.description || '',
        b.contentPreview,
        b.filePath || null,
        req.user!.name,
        now
      ]
    );

    await recordAuditLog(req, 'EVIDENCE_ATTACHED', 'evidence', id, `Attached proof: ${b.title}`);

    const created = await getOne('SELECT * FROM evidence WHERE id = ?', [id]);
    res.status(201).json({ success: true, data: created });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.delete('/:id', async (req: Request, res: Response): Promise<void> => {
  try {
    await execute('DELETE FROM evidence WHERE id = ?', [req.params.id]);
    await recordAuditLog(req, 'EVIDENCE_DELETED', 'evidence', req.params.id, 'Deleted evidence artifact');
    res.json({ success: true, message: 'Evidence deleted.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
