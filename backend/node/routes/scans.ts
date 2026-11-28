import { Router, Request, Response } from 'express';
import { z } from 'zod';
import { query, getOne, execute } from '../config/db';
import { authenticateJWT } from '../middleware/auth';
import { scanLimiter } from '../middleware/rateLimiter';
import { validateBody } from '../middleware/validation';
import { recordAuditLog } from '../middleware/auditLogger';
import { executePassiveScan, validateScanTargetUrl } from '../services/scanner/passiveEngine';

const router = Router();
router.use(authenticateJWT);

const startScanSchema = z.object({
  targetId: z.string(),
  scanType: z.enum(['full_passive', 'headers_and_tls', 'owasp_top10_audit', 'api_security', 'passive_quick']).default('full_passive'),
  selectedChecks: z.array(z.string()).optional()
});

router.get('/', async (req: Request, res: Response): Promise<void> => {
  try {
    const scans = await query(`
      SELECT s.*, t.name as target_name, t.url as target_url
      FROM scans s
      JOIN targets t ON s.target_id = t.id
      ORDER BY s.start_time DESC
    `);

    const formatted = scans.map((s) => ({
      id: s.id,
      targetId: s.target_id,
      targetName: s.target_name,
      targetUrl: s.target_url,
      scanType: s.scan_type,
      isSimulated: s.is_simulated === 1,
      status: s.status,
      progress: s.progress,
      startTime: s.start_time,
      endTime: s.end_time,
      initiatedBy: s.initiated_by,
      findingsCount: {
        critical: s.critical_count,
        high: s.high_count,
        medium: s.medium_count,
        low: s.low_count,
        info: s.info_count
      },
      advisoryRiskPrediction: s.ml_advisory ? JSON.parse(s.ml_advisory) : null,
      advisory_risk_prediction: s.ml_advisory ? JSON.parse(s.ml_advisory) : null,
      mlAdvisory: s.ml_advisory ? JSON.parse(s.ml_advisory) : null,
      logs: s.logs ? JSON.parse(s.logs) : []
    }));

    res.json({ success: true, data: formatted });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get('/:id', async (req: Request, res: Response): Promise<void> => {
  try {
    const scan = await getOne(
      `SELECT s.*, t.name as target_name, t.url as target_url
       FROM scans s
       JOIN targets t ON s.target_id = t.id
       WHERE s.id = ?`,
      [req.params.id]
    );

    if (!scan) {
      res.status(404).json({ success: false, message: 'Scan not found' });
      return;
    }

    const checks = await query('SELECT * FROM scan_checks WHERE scan_id = ?', [scan.id]);
    const findings = await query('SELECT * FROM vulnerabilities WHERE scan_id = ?', [scan.id]);

    res.json({
      success: true,
      data: {
        id: scan.id,
        targetId: scan.target_id,
        targetName: scan.target_name,
        targetUrl: scan.target_url,
        scanType: scan.scan_type,
        isSimulated: scan.is_simulated === 1,
        status: scan.status,
        progress: scan.progress,
        startTime: scan.start_time,
        endTime: scan.end_time,
        initiatedBy: scan.initiated_by,
        findingsCount: {
          critical: scan.critical_count,
          high: scan.high_count,
          medium: scan.medium_count,
          low: scan.low_count,
          info: scan.info_count
        },
        checksRun: checks,
        findings,
        advisoryRiskPrediction: scan.ml_advisory ? JSON.parse(scan.ml_advisory) : null,
        advisory_risk_prediction: scan.ml_advisory ? JSON.parse(scan.ml_advisory) : null,
        mlAdvisory: scan.ml_advisory ? JSON.parse(scan.ml_advisory) : null,
        logs: scan.logs ? JSON.parse(scan.logs) : []
      }
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/start', scanLimiter, validateBody(startScanSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const { targetId, scanType } = req.body;

    const target = await getOne<{
      id: string;
      name: string;
      url: string;
      authorization_status: string;
      authorized_by: string;
      risk_score: number;
    }>('SELECT * FROM targets WHERE id = ?', [targetId]);

    if (!target) {
      res.status(404).json({ success: false, message: 'Target not found' });
      return;
    }

    if ((target as any).is_archived) {
      res.status(400).json({
        success: false,
        message: 'Archived targets cannot be scanned. Restore the target to active status before scanning.'
      });
      return;
    }

    // MANDATORY AUTHORIZATION VERIFICATION
    if (target.authorization_status !== 'authorized') {
      res.status(403).json({
        success: false,
        message: `Forbidden: Target '${target.name}' is currently '${target.authorization_status}'. Legal compliance requires explicit authorized status before assessments can be initiated.`
      });
      return;
    }

    const scanId = `scn-${Date.now().toString().slice(-6)}`;
    const startTimeStr = new Date().toISOString().replace('T', ' ').substring(0, 19);

    // Initial scan record
    await execute(
      `INSERT INTO scans (id, target_id, scan_type, is_simulated, status, progress, start_time, initiated_by)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [scanId, target.id, scanType, 0, 'running', 20, startTimeStr, req.user!.name]
    );

    await recordAuditLog(req, 'SCAN_INITIATED', 'scans', scanId, `Target: ${target.name} (${target.url})`);

    // Execute real passive check engine
    const outcome = await executePassiveScan(target.url, scanType);
    const endTimeStr = new Date().toISOString().replace('T', ' ').substring(0, 19);

    // Call SentinelAI ML Decision Tree Advisory prediction with observed headers
    let mlAdvisory: any = null;
    try {
      const pythonUrl = process.env.PYTHON_BACKEND_URL || 'http://127.0.0.1:8000';
      const mlRes = await fetch(`${pythonUrl}/api/predict-risk`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ headers: outcome.headers || {} })
      });
      if (mlRes.ok) {
        mlAdvisory = await mlRes.json();
      }
    } catch (err: any) {
      console.warn('[ML Advisory] Python risk prediction service unreachable during scan:', err.message);
    }

    // Save checks
    for (const chk of outcome.checks) {
      const chkId = `chk-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`;
      await execute(
        `INSERT INTO scan_checks (id, scan_id, name, category, status, severity, description, evidence, explanation, remediation, timestamp)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          chkId,
          scanId,
          chk.name,
          chk.category,
          chk.status,
          chk.severity,
          chk.explanation,
          chk.evidence,
          chk.explanation,
          chk.remediation,
          chk.timestamp
        ]
      );
    }

    // Save identified vulnerabilities
    let critCount = 0;
    let highCount = 0;
    let medCount = 0;
    let lowCount = 0;
    let infoCount = 0;

    for (const f of outcome.findingsToSave) {
      const vulnId = `vuln-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`;
      if (f.severity === 'critical') critCount++;
      else if (f.severity === 'high') highCount++;
      else if (f.severity === 'medium') medCount++;
      else if (f.severity === 'low') lowCount++;
      else infoCount++;

      await execute(
        `INSERT INTO vulnerabilities (
          id, target_id, scan_id, name, severity, category, cwe, owasp, cvss_score, status,
          reproducibility_status, validation_status, affected_component, url_path,
          description, risk_explanation, reproduction_steps, recommended_remediation,
          discovery_date, is_simulated, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          vulnId,
          target.id,
          scanId,
          f.name,
          f.severity,
          f.category,
          f.cwe,
          f.owasp,
          f.cvssScore,
          'open',
          'reproducible',
          'validated',
          f.affectedComponent,
          f.urlPath,
          f.description,
          f.riskExplanation,
          JSON.stringify(f.reproductionSteps),
          f.recommendedRemediation,
          new Date().toISOString().split('T')[0],
          0, // Real check
          new Date().toISOString(),
          new Date().toISOString()
        ]
      );

      // If critical finding, generate immediate notification alert
      if (f.severity === 'critical') {
        const notifId = `notif-${Date.now()}`;
        await execute(
          `INSERT INTO notifications (id, user_id, title, message, type, is_read, timestamp)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
          [
            notifId,
            req.user!.id,
            `Critical Security Finding: ${f.name}`,
            `A critical vulnerability (CVSS ${f.cvssScore}) was identified on ${target.name}. Immediate triage required.`,
            'critical',
            0,
            new Date().toISOString()
          ]
        );
      }
    }

    // Calculate updated target risk score
    const deduction = (critCount * 18) + (highCount * 10) + (medCount * 5) + (lowCount * 2);
    const updatedScore = Math.max(15, Math.min(100, 100 - deduction));

    await execute('UPDATE targets SET last_scan_date = ?, risk_score = ? WHERE id = ?', [
      endTimeStr,
      updatedScore,
      target.id
    ]);

    // Update scan status to completed
    await execute(
      `UPDATE scans
       SET status = 'completed',
           progress = 100,
           end_time = ?,
           critical_count = ?,
           high_count = ?,
           medium_count = ?,
           low_count = ?,
           info_count = ?,
           logs = ?,
           ml_advisory = ?
       WHERE id = ?`,
      [endTimeStr, critCount, highCount, medCount, lowCount, infoCount, JSON.stringify(outcome.logs), mlAdvisory ? JSON.stringify(mlAdvisory) : null, scanId]
    );

    const completedScan = await getOne(
      `SELECT s.*, t.name as target_name, t.url as target_url
       FROM scans s
       JOIN targets t ON s.target_id = t.id
       WHERE s.id = ?`,
      [scanId]
    );

    res.status(201).json({
      success: true,
      data: {
        id: completedScan.id,
        targetId: completedScan.target_id,
        targetName: completedScan.target_name,
        targetUrl: completedScan.target_url,
        scanType: completedScan.scan_type,
        isSimulated: false,
        status: completedScan.status,
        progress: 100,
        startTime: completedScan.start_time,
        endTime: completedScan.end_time,
        initiatedBy: completedScan.initiated_by,
        findingsCount: {
          critical: critCount,
          high: highCount,
          medium: medCount,
          low: lowCount,
          info: infoCount
        },
        advisoryRiskPrediction: mlAdvisory,
        advisory_risk_prediction: mlAdvisory,
        mlAdvisory,
        checksRun: outcome.checks,
        logs: outcome.logs
      }
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.delete('/:id', async (req: Request, res: Response): Promise<void> => {
  try {
    await execute('DELETE FROM scans WHERE id = ?', [req.params.id]);
    await recordAuditLog(req, 'SCAN_DELETED', 'scans', req.params.id, 'Deleted scan record');
    res.json({ success: true, message: 'Scan record deleted.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
