import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { query, getOne, execute } from '../config/db';
import { authenticateJWT, requireRole } from '../middleware/auth';
import { validateBody } from '../middleware/validation';
import { recordAuditLog } from '../middleware/auditLogger';

const router = Router();
router.use(authenticateJWT);

const createIncidentSchema = z.object({
  title: z.string().min(3),
  targetId: z.string(),
  vulnerabilityId: z.string().optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low']).default('high'),
  assignedTo: z.string().optional(),
  assignedName: z.string().optional(),
  deadline: z.string().optional(),
  description: z.string().optional().default(''),
  actionPlan: z.string().optional().default('')
});

const updateIncidentSchema = z.object({
  title: z.string().optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low']).optional(),
  status: z.enum(['open', 'investigating', 'contained', 'resolved']).optional(),
  assignedTo: z.string().optional(),
  assignedName: z.string().optional(),
  deadline: z.string().optional(),
  description: z.string().optional(),
  actionPlan: z.string().optional()
});

router.get('/', async (req: Request, res: Response): Promise<void> => {
  try {
    const incidents = await query(`
      SELECT i.*, t.name as target_name, t.url as target_url
      FROM incidents i
      JOIN targets t ON i.target_id = t.id
      ORDER BY CASE i.severity
        WHEN 'critical' THEN 1
        WHEN 'high' THEN 2
        WHEN 'medium' THEN 3
        ELSE 4 END, i.created_at DESC
    `);

    res.json({
      success: true,
      data: incidents.map((inc) => ({
        id: inc.id,
        title: inc.title,
        targetId: inc.target_id,
        targetName: inc.target_name,
        targetUrl: inc.target_url,
        vulnerabilityId: inc.vulnerability_id,
        severity: inc.severity,
        status: inc.status,
        assignedTo: inc.assigned_to,
        assignedName: inc.assigned_name,
        deadline: inc.deadline,
        description: inc.description,
        actionPlan: inc.action_plan,
        createdAt: inc.created_at,
        updatedAt: inc.updated_at
      }))
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/', validateBody(createIncidentSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const b = req.body;
    const target = await getOne('SELECT id, name FROM targets WHERE id = ?', [b.targetId]);
    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const id = `inc-${Date.now().toString().slice(-5)}`;
    const now = new Date().toISOString();

    await execute(
      `INSERT INTO incidents (id, title, target_id, vulnerability_id, severity, status, assigned_to, assigned_name, deadline, description, action_plan, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        b.title,
        target.id,
        b.vulnerabilityId || null,
        b.severity,
        'open',
        b.assignedTo || req.user!.id,
        b.assignedName || req.user!.name,
        b.deadline || null,
        b.description,
        b.actionPlan,
        now,
        now
      ]
    );

    // Notify user
    await execute(
      `INSERT INTO notifications (id, user_id, title, message, type, is_read, timestamp)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        `notif-${Date.now()}`,
        req.user!.id,
        `Incident Created: ${b.title}`,
        `New ${b.severity.toUpperCase()} incident registered for ${target.name}.`,
        b.severity === 'critical' ? 'critical' : 'warning',
        0,
        now
      ]
    );

    await recordAuditLog(req, 'INCIDENT_CREATED', 'incidents', id, `Incident: ${b.title} (${b.severity})`);

    const created = await getOne('SELECT * FROM incidents WHERE id = ?', [id]);
    res.status(201).json({ success: true, data: created });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.put('/:id', validateBody(updateIncidentSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const existing = await getOne('SELECT * FROM incidents WHERE id = ?', [req.params.id]);
    if (!existing) {
      res.status(404).json({ success: false, message: 'Incident not found' });
      return;
    }

    const b = req.body;
    const now = new Date().toISOString();

    await execute(
      `UPDATE incidents
       SET title = COALESCE(?, title),
           severity = COALESCE(?, severity),
           status = COALESCE(?, status),
           assigned_to = COALESCE(?, assigned_to),
           assigned_name = COALESCE(?, assigned_name),
           deadline = COALESCE(?, deadline),
           description = COALESCE(?, description),
           action_plan = COALESCE(?, action_plan),
           updated_at = ?
       WHERE id = ?`,
      [
        b.title ?? null,
        b.severity ?? null,
        b.status ?? null,
        b.assignedTo ?? null,
        b.assignedName ?? null,
        b.deadline ?? null,
        b.description ?? null,
        b.actionPlan ?? null,
        now,
        req.params.id
      ]
    );

    await recordAuditLog(req, 'INCIDENT_UPDATED', 'incidents', req.params.id, `Status: ${b.status || existing.status}`);

    res.json({ success: true, message: 'Incident updated successfully.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.delete('/:id', requireRole(['admin', 'security_lead']), async (req: Request, res: Response): Promise<void> => {
  try {
    await execute('DELETE FROM incidents WHERE id = ?', [req.params.id]);
    await recordAuditLog(req, 'INCIDENT_DELETED', 'incidents', req.params.id, 'Deleted incident record');
    res.json({ success: true, message: 'Incident removed.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
