import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { query, getOne, execute } from '../config/db';
import { authenticateJWT, requireRole } from '../middleware/auth';
import { validateBody } from '../middleware/validation';
import { recordAuditLog } from '../middleware/auditLogger';
import { validateScanTargetUrl } from '../services/scanner/passiveEngine';

const router = Router();

// Protect all target routes with JWT authentication
router.use(authenticateJWT);

const targetCreateSchema = z.object({
  name: z.string().min(2),
  url: z.string().url(),
  environment: z.enum(['production', 'staging', 'development']),
  description: z.string().optional().default(''),
  authorizationStatus: z.enum(['authorized', 'pending', 'unauthorized']).default('authorized'),
  authorizedBy: z.string().optional().default('Assessor Office'),
  tags: z.array(z.string()).optional().default([])
});

const targetUpdateSchema = targetCreateSchema.partial();

router.get('/', async (req: Request, res: Response): Promise<void> => {
  try {
    const { environment, authorizationStatus, search, archived } = req.query;

    let sql = 'SELECT * FROM targets WHERE 1=1';
    const params: any[] = [];

    if (!['admin', 'security_lead'].includes(req.user!.role)) {
      sql += ' AND created_by = ?';
      params.push(req.user!.id);
    }

    if (archived === 'true' || archived === '1') {
      sql += ' AND is_archived = 1';
    } else {
      sql += ' AND (is_archived = 0 OR is_archived IS NULL)';
    }

    if (environment && environment !== 'ALL') {
      sql += ' AND environment = ?';
      params.push(environment);
    }

    if (authorizationStatus && authorizationStatus !== 'ALL') {
      sql += ' AND authorization_status = ?';
      params.push(authorizationStatus);
    }

    if (search) {
      sql += ' AND (name LIKE ? OR url LIKE ? OR description LIKE ?)';
      const s = `%${search}%`;
      params.push(s, s, s);
    }

    sql += ' ORDER BY created_at DESC';

    const rows = await query(sql, params);

    const formatted = rows.map((r) => ({
      id: r.id,
      name: r.name,
      url: r.url,
      environment: r.environment,
      description: r.description,
      authorizationStatus: r.authorization_status,
      authorizedBy: r.authorized_by,
      authorizationDate: r.authorization_date,
      lastScanDate: r.last_scan_date,
      riskScore: r.risk_score,
      createdAt: r.created_at,
      isArchived: Boolean(r.is_archived),
      archivedAt: r.archived_at || null,
      previousAuthorizationStatus: r.previous_authorization_status || null,
      tags: r.tags ? r.tags.split(',').map((t: string) => t.trim()).filter(Boolean) : []
    }));

    res.json({ success: true, data: formatted });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get('/archived', async (req: Request, res: Response): Promise<void> => {
  req.query.archived = 'true';
  try {
    let sql = 'SELECT * FROM targets WHERE is_archived = 1';
    const params: any[] = [];
    if (!['admin', 'security_lead'].includes(req.user!.role)) {
      sql += ' AND created_by = ?';
      params.push(req.user!.id);
    }
    sql += ' ORDER BY archived_at DESC, created_at DESC';
    const rows = await query(sql, params);
    const formatted = rows.map((r) => ({
      id: r.id,
      name: r.name,
      url: r.url,
      environment: r.environment,
      description: r.description,
      authorizationStatus: r.authorization_status,
      authorizedBy: r.authorized_by,
      authorizationDate: r.authorization_date,
      lastScanDate: r.last_scan_date,
      riskScore: r.risk_score,
      createdAt: r.created_at,
      isArchived: true,
      archivedAt: r.archived_at || null,
      previousAuthorizationStatus: r.previous_authorization_status || null,
      tags: r.tags ? r.tags.split(',').map((t: string) => t.trim()).filter(Boolean) : []
    }));
    res.json({ success: true, data: formatted });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get('/:id', async (req: Request, res: Response): Promise<void> => {
  try {
    const target = await getOne('SELECT * FROM targets WHERE id = ?', [req.params.id]);
    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const recentScans = await query(
      'SELECT id, scan_type, status, progress, start_time, end_time, critical_count, high_count, medium_count FROM scans WHERE target_id = ? ORDER BY start_time DESC LIMIT 5',
      [target.id]
    );

    const findings = await query(
      'SELECT id, name, severity, category, cvss_score, status FROM vulnerabilities WHERE target_id = ? ORDER BY cvss_score DESC',
      [target.id]
    );

    res.json({
      success: true,
      data: {
        ...target,
        authorizationStatus: target.authorization_status,
        authorizedBy: target.authorized_by,
        authorizationDate: target.authorization_date,
        lastScanDate: target.last_scan_date,
        riskScore: target.risk_score,
        tags: target.tags ? target.tags.split(',').map((t: string) => t.trim()).filter(Boolean) : [],
        recentScans,
        findings
      }
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/', validateBody(targetCreateSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const { name, url, environment, description, authorizationStatus, authorizedBy, tags } = req.body;

    const urlCheck = validateScanTargetUrl(url);
    if (!urlCheck.valid) {
      res.status(400).json({ success: false, message: `Invalid target URL: ${urlCheck.reason}` });
      return;
    }

    const id = `tgt-${Date.now().toString().slice(-5)}`;
    const now = new Date().toISOString().split('T')[0];
    const tagsStr = Array.isArray(tags) ? tags.join(', ') : tags;

    await execute(
      `INSERT INTO targets (id, name, url, environment, description, authorization_status, authorized_by, authorization_date, created_by, risk_score, tags, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        name,
        url,
        environment,
        description || '',
        authorizationStatus || 'authorized',
        authorizedBy || req.user!.name,
        now,
        req.user!.id,
        100,
        tagsStr || '',
        now
      ]
    );

    await recordAuditLog(req, 'TARGET_CREATED', 'targets', id, `Registered target: ${name} (${url})`);

    const created = await getOne('SELECT * FROM targets WHERE id = ?', [id]);
    res.status(201).json({
      success: true,
      data: {
        ...created,
        authorizationStatus: created.authorization_status,
        authorizedBy: created.authorized_by,
        authorizationDate: created.authorization_date,
        tags: tags || []
      }
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.put('/:id', validateBody(targetUpdateSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const existing = await getOne('SELECT * FROM targets WHERE id = ?', [req.params.id]);
    if (!existing) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const { name, url, environment, description, authorizationStatus, authorizedBy, tags } = req.body;

    if (url) {
      const urlCheck = validateScanTargetUrl(url);
      if (!urlCheck.valid) {
        res.status(400).json({ success: false, message: `Invalid target URL: ${urlCheck.reason}` });
        return;
      }
    }

    const updatedTags = tags !== undefined ? (Array.isArray(tags) ? tags.join(', ') : tags) : existing.tags;

    await execute(
      `UPDATE targets
       SET name = COALESCE(?, name),
           url = COALESCE(?, url),
           environment = COALESCE(?, environment),
           description = COALESCE(?, description),
           authorization_status = COALESCE(?, authorization_status),
           authorized_by = COALESCE(?, authorized_by),
           tags = COALESCE(?, tags)
       WHERE id = ?`,
      [
        name ?? null,
        url ?? null,
        environment ?? null,
        description ?? null,
        authorizationStatus ?? null,
        authorizedBy ?? null,
        updatedTags ?? null,
        req.params.id
      ]
    );

    await recordAuditLog(req, 'TARGET_UPDATED', 'targets', req.params.id, `Target modified`);

    const updated = await getOne('SELECT * FROM targets WHERE id = ?', [req.params.id]);
    res.json({
      success: true,
      data: {
        ...updated,
        authorizationStatus: updated.authorization_status,
        authorizedBy: updated.authorized_by,
        tags: updated.tags ? updated.tags.split(',').map((t: string) => t.trim()).filter(Boolean) : []
      }
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.delete('/:id', requireRole(['admin', 'security_lead']), async (req: Request, res: Response): Promise<void> => {
  try {
    const target = await getOne('SELECT * FROM targets WHERE id = ?', [req.params.id]);
    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const now = new Date().toISOString();
    await execute(
      'UPDATE targets SET is_archived = 1, archived_at = ?, previous_authorization_status = authorization_status WHERE id = ?',
      [now, req.params.id]
    );
    await recordAuditLog(req, 'TARGET_ARCHIVED', 'targets', req.params.id, `Archived target ${target.name}`);

    res.json({ success: true, message: 'Target archived successfully.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/:id/archive', requireRole(['admin', 'security_lead']), async (req: Request, res: Response): Promise<void> => {
  try {
    const target = await getOne('SELECT * FROM targets WHERE id = ?', [req.params.id]);
    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const now = new Date().toISOString();
    await execute(
      'UPDATE targets SET is_archived = 1, archived_at = ?, previous_authorization_status = authorization_status WHERE id = ?',
      [now, req.params.id]
    );
    await recordAuditLog(req, 'TARGET_ARCHIVED', 'targets', req.params.id, `Archived target ${target.name}`);

    const updated = await getOne('SELECT * FROM targets WHERE id = ?', [req.params.id]);
    res.json({ success: true, message: 'Target archived successfully', data: updated });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/:id/restore', requireRole(['admin', 'security_lead']), async (req: Request, res: Response): Promise<void> => {
  try {
    const target = await getOne('SELECT * FROM targets WHERE id = ?', [req.params.id]);
    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const wasAuthorized = target.previous_authorization_status === 'authorized' && Boolean(target.authorized_by);
    const newStatus = wasAuthorized ? 'authorized' : 'pending';

    await execute(
      'UPDATE targets SET is_archived = 0, archived_at = NULL, authorization_status = ? WHERE id = ?',
      [newStatus, req.params.id]
    );
    await recordAuditLog(req, 'TARGET_RESTORED', 'targets', req.params.id, `Restored target ${target.name}`);

    const updated = await getOne('SELECT * FROM targets WHERE id = ?', [req.params.id]);
    res.json({ success: true, message: 'Target restored successfully', data: updated });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Authorization Status Toggle
router.post('/:id/authorize', requireRole(['admin', 'security_lead']), async (req: Request, res: Response): Promise<void> => {
  try {
    const { authorized, authorizedBy } = req.body;
    const target = await getOne('SELECT * FROM targets WHERE id = ?', [req.params.id]);
    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const newStatus = authorized ? 'authorized' : 'unauthorized';
    const signatory = authorized ? (authorizedBy || req.user!.name) : 'Authorization Revoked';
    const now = new Date().toISOString().split('T')[0];

    await execute(
      'UPDATE targets SET authorization_status = ?, authorized_by = ?, authorization_date = ? WHERE id = ?',
      [newStatus, signatory, now, req.params.id]
    );

    await recordAuditLog(
      req,
      authorized ? 'TARGET_AUTHORIZED' : 'TARGET_AUTHORIZATION_REVOKED',
      'targets',
      req.params.id,
      `Signatory: ${signatory}`
    );

    res.json({
      success: true,
      message: `Target status updated to ${newStatus}`,
      authorizationStatus: newStatus,
      authorizedBy: signatory,
      authorizationDate: now
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
