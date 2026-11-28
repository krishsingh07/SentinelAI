import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { query, getOne, execute } from '../config/db';
import { authenticateJWT } from '../middleware/auth';
import { validateBody } from '../middleware/validation';
import { recordAuditLog } from '../middleware/auditLogger';

const router = Router();
router.use(authenticateJWT);

const createFindingSchema = z.object({
  targetId: z.string(),
  name: z.string().min(2),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'informational']),
  category: z.string(),
  cwe: z.string().optional().default('CWE-200'),
  owasp: z.string().optional().default('A05:2021-Security Misconfiguration'),
  cvssScore: z.number().min(0).max(10).default(5.0),
  cvssVector: z.string().optional(),
  affectedComponent: z.string().optional().default('/'),
  urlPath: z.string().optional().default(''),
  parameter: z.string().optional(),
  description: z.string().optional().default(''),
  riskExplanation: z.string().optional().default(''),
  reproductionSteps: z.array(z.string()).optional().default([]),
  recommendedRemediation: z.string().optional().default(''),
  assignedTo: z.string().optional(),
  remediationDeadline: z.string().optional()
});

const updateFindingSchema = createFindingSchema.partial().extend({
  status: z.enum(['open', 'in_review', 'confirmed', 'resolved', 'false_positive']).optional(),
  reproducibilityStatus: z.enum(['reproducible', 'not_reproducible', 'needs_retest', 'untested']).optional(),
  validationStatus: z.enum(['validated', 'pending_validation', 'rejected']).optional()
});

router.get('/', async (req: Request, res: Response): Promise<void> => {
  try {
    const { severity, category, status, targetId, search, assignedTo, dateFrom, dateTo } = req.query;

    let sql = `
      SELECT v.*, t.name as target_name, t.url as target_url
      FROM vulnerabilities v
      JOIN targets t ON v.target_id = t.id
      WHERE 1=1
    `;
    const params: any[] = [];

    if (!['admin', 'security_lead'].includes(req.user!.role)) {
      sql += ' AND (v.assigned_to = ? OR v.target_id IN (SELECT id FROM targets WHERE created_by = ?))';
      params.push(req.user!.id, req.user!.id);
    }

    if (severity && severity !== 'ALL') {
      sql += ' AND v.severity = ?';
      params.push((severity as string).toLowerCase());
    }

    if (category && category !== 'ALL') {
      sql += ' AND v.category LIKE ?';
      params.push(`%${category}%`);
    }

    if (status && status !== 'ALL') {
      sql += ' AND v.status = ?';
      params.push((status as string).toLowerCase());
    }

    if (targetId && targetId !== 'ALL') {
      sql += ' AND v.target_id = ?';
      params.push(targetId);
    }

    if (assignedTo) {
      sql += ' AND v.assigned_to = ?';
      params.push(assignedTo);
    }

    if (dateFrom) {
      sql += ' AND v.discovery_date >= ?';
      params.push(dateFrom);
    }

    if (dateTo) {
      sql += ' AND v.discovery_date <= ?';
      params.push(dateTo);
    }

    if (search) {
      sql += ' AND (v.name LIKE ? OR v.description LIKE ? OR v.affected_component LIKE ? OR v.cwe LIKE ?)';
      const s = `%${search}%`;
      params.push(s, s, s, s);
    }

    sql += ' ORDER BY v.cvss_score DESC, v.created_at DESC';

    const rows = await query(sql, params);

    const formatted = rows.map((r) => ({
      id: r.id,
      targetId: r.target_id,
      targetName: r.target_name,
      targetUrl: r.target_url,
      scanId: r.scan_id,
      name: r.name,
      severity: r.severity,
      category: r.category,
      cwe: r.cwe,
      owasp: r.owasp,
      cvssScore: r.cvss_score,
      cvssVector: r.cvss_vector,
      status: r.status,
      reproducibilityStatus: r.reproducibility_status,
      validationStatus: r.validation_status,
      affectedComponent: r.affected_component,
      urlPath: r.url_path,
      parameter: r.parameter,
      description: r.description,
      riskExplanation: r.risk_explanation,
      reproductionSteps: r.reproduction_steps ? JSON.parse(r.reproduction_steps) : [],
      recommendedRemediation: r.recommended_remediation,
      assignedTo: r.assigned_to,
      remediationDeadline: r.remediation_deadline,
      discoveryDate: r.discovery_date,
      isSimulated: r.is_simulated === 1,
      createdAt: r.created_at,
      updatedAt: r.updated_at
    }));

    res.json({ success: true, data: formatted });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get('/:id', async (req: Request, res: Response): Promise<void> => {
  try {
    const vuln = await getOne(
      `SELECT v.*, t.name as target_name, t.url as target_url
       FROM vulnerabilities v
       JOIN targets t ON v.target_id = t.id
       WHERE v.id = ?`,
      [req.params.id]
    );

    if (!vuln) {
      res.status(404).json({ success: false, message: 'Vulnerability record not found' });
      return;
    }

    const history = await query('SELECT * FROM vulnerability_history WHERE vulnerability_id = ? ORDER BY timestamp DESC', [vuln.id]);
    const evidence = await query('SELECT * FROM evidence WHERE vulnerability_id = ?', [vuln.id]);

    res.json({
      success: true,
      data: {
        id: vuln.id,
        targetId: vuln.target_id,
        targetName: vuln.target_name,
        targetUrl: vuln.target_url,
        scanId: vuln.scan_id,
        name: vuln.name,
        severity: vuln.severity,
        category: vuln.category,
        cwe: vuln.cwe,
        owasp: vuln.owasp,
        cvssScore: vuln.cvss_score,
        cvssVector: vuln.cvss_vector,
        status: vuln.status,
        reproducibilityStatus: vuln.reproducibility_status,
        validationStatus: vuln.validation_status,
        affectedComponent: vuln.affected_component,
        urlPath: vuln.url_path,
        parameter: vuln.parameter,
        description: vuln.description,
        riskExplanation: vuln.risk_explanation,
        reproductionSteps: vuln.reproduction_steps ? JSON.parse(vuln.reproduction_steps) : [],
        recommendedRemediation: vuln.recommended_remediation,
        assignedTo: vuln.assigned_to,
        remediationDeadline: vuln.remediation_deadline,
        discoveryDate: vuln.discovery_date,
        isSimulated: vuln.is_simulated === 1,
        history,
        evidence
      }
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/', validateBody(createFindingSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const b = req.body;
    const target = await getOne('SELECT id, name FROM targets WHERE id = ?', [b.targetId]);
    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    const id = `vuln-${Date.now().toString().slice(-6)}`;
    const now = new Date().toISOString();
    const today = now.split('T')[0];

    await execute(
      `INSERT INTO vulnerabilities (
        id, target_id, name, severity, category, cwe, owasp, cvss_score, cvss_vector,
        status, reproducibility_status, validation_status, affected_component, url_path, parameter,
        description, risk_explanation, reproduction_steps, recommended_remediation,
        assigned_to, remediation_deadline, discovery_date, is_simulated, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        target.id,
        b.name,
        b.severity,
        b.category,
        b.cwe || 'CWE-200',
        b.owasp || 'A05:2021-Security Misconfiguration',
        b.cvssScore || 5.0,
        b.cvssVector || 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N',
        'open',
        'reproducible',
        'validated',
        b.affectedComponent || '/',
        b.urlPath || '',
        b.parameter || null,
        b.description || '',
        b.riskExplanation || '',
        JSON.stringify(b.reproductionSteps || []),
        b.recommendedRemediation || '',
        b.assignedTo || req.user!.name,
        b.remediationDeadline || null,
        today,
        0,
        now,
        now
      ]
    );

    // Record creation history
    await execute(
      `INSERT INTO vulnerability_history (id, vulnerability_id, user_id, user_name, action, details, timestamp)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [`vh-${Date.now()}`, id, req.user!.id, req.user!.name, 'CREATED', 'Manual security finding recorded by assessor', now]
    );

    await recordAuditLog(req, 'VULNERABILITY_CREATED', 'vulnerabilities', id, `Created finding: ${b.name}`);

    const created = await getOne('SELECT * FROM vulnerabilities WHERE id = ?', [id]);
    res.status(201).json({ success: true, data: created });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.put('/:id', validateBody(updateFindingSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const existing = await getOne('SELECT * FROM vulnerabilities WHERE id = ?', [req.params.id]);
    if (!existing) {
      res.status(404).json({ success: false, message: 'Finding not found' });
      return;
    }

    const b = req.body;
    const now = new Date().toISOString();

    const reproSteps = b.reproductionSteps !== undefined ? JSON.stringify(b.reproductionSteps) : existing.reproduction_steps;

    await execute(
      `UPDATE vulnerabilities
       SET name = COALESCE(?, name),
           severity = COALESCE(?, severity),
           category = COALESCE(?, category),
           cwe = COALESCE(?, cwe),
           cvss_score = COALESCE(?, cvss_score),
           status = COALESCE(?, status),
           reproducibility_status = COALESCE(?, reproducibility_status),
           validation_status = COALESCE(?, validation_status),
           affected_component = COALESCE(?, affected_component),
           url_path = COALESCE(?, url_path),
           description = COALESCE(?, description),
           risk_explanation = COALESCE(?, risk_explanation),
           reproduction_steps = COALESCE(?, reproduction_steps),
           recommended_remediation = COALESCE(?, recommended_remediation),
           assigned_to = COALESCE(?, assigned_to),
           remediation_deadline = COALESCE(?, remediation_deadline),
           updated_at = ?
       WHERE id = ?`,
      [
        b.name ?? null,
        b.severity ?? null,
        b.category ?? null,
        b.cwe ?? null,
        b.cvssScore ?? null,
        b.status ?? null,
        b.reproducibilityStatus ?? null,
        b.validationStatus ?? null,
        b.affectedComponent ?? null,
        b.urlPath ?? null,
        b.description ?? null,
        b.riskExplanation ?? null,
        reproSteps,
        b.recommendedRemediation ?? null,
        b.assignedTo ?? null,
        b.remediationDeadline ?? null,
        now,
        req.params.id
      ]
    );

    // Record update in history
    await execute(
      `INSERT INTO vulnerability_history (id, vulnerability_id, user_id, user_name, action, details, timestamp)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [`vh-${Date.now()}`, req.params.id, req.user!.id, req.user!.name, 'UPDATED', 'Finding metadata updated', now]
    );

    res.json({ success: true, message: 'Finding updated.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

// Validate & Status Transition Endpoint
router.post('/:id/validate', async (req: Request, res: Response): Promise<void> => {
  try {
    const { status, reproducibilityStatus, validationStatus, note } = req.body;
    const existing = await getOne('SELECT * FROM vulnerabilities WHERE id = ?', [req.params.id]);
    if (!existing) {
      res.status(404).json({ success: false, message: 'Finding not found' });
      return;
    }

    const now = new Date().toISOString();

    await execute(
      `UPDATE vulnerabilities
       SET status = COALESCE(?, status),
           reproducibility_status = COALESCE(?, reproducibility_status),
           validation_status = COALESCE(?, validation_status),
           updated_at = ?
       WHERE id = ?`,
      [status || null, reproducibilityStatus || null, validationStatus || null, now, req.params.id]
    );

    const historyDetail = [
      status ? `Status -> ${status.toUpperCase()}` : null,
      reproducibilityStatus ? `Reproducibility -> ${reproducibilityStatus}` : null,
      validationStatus ? `Validation -> ${validationStatus}` : null,
      note ? `Note: ${note}` : null
    ]
      .filter(Boolean)
      .join('; ');

    await execute(
      `INSERT INTO vulnerability_history (id, vulnerability_id, user_id, user_name, action, details, timestamp)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [`vh-${Date.now()}`, req.params.id, req.user!.id, req.user!.name, 'VALIDATION_CHANGE', historyDetail, now]
    );

    await recordAuditLog(req, 'VULNERABILITY_VALIDATED', 'vulnerabilities', req.params.id, historyDetail);

    res.json({ success: true, message: 'Triage lifecycle updated successfully.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.delete('/:id', async (req: Request, res: Response): Promise<void> => {
  try {
    await execute('DELETE FROM vulnerabilities WHERE id = ?', [req.params.id]);
    await recordAuditLog(req, 'VULNERABILITY_DELETED', 'vulnerabilities', req.params.id, 'Finding removed');
    res.json({ success: true, message: 'Vulnerability deleted.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
