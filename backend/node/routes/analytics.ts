import { Router, Request, Response } from 'express';
import { query, getOne } from '../config/db';
import { authenticateJWT } from '../middleware/auth';

const router = Router();
router.use(authenticateJWT);

router.get('/overview', async (req: Request, res: Response): Promise<void> => {
  try {
    const { targetId, dateFrom, dateTo } = req.query;
    const isPrivileged = ['admin', 'security_lead'].includes(req.user!.role);

    let targetScopeSql = 'SELECT id, name, environment, risk_score FROM targets';
    const targetScopeParams: any[] = [];
    if (!isPrivileged) {
      targetScopeSql += ' WHERE created_by = ?';
      targetScopeParams.push(req.user!.id);
    }

    const targets = await query(targetScopeSql, targetScopeParams);

    let vulnerabilitySql = `
      SELECT id, severity, category, status, reproducibility_status, validation_status, discovery_date, target_id
      FROM vulnerabilities
      WHERE 1=1
    `;
    const vulnerabilityParams: any[] = [];

    if (!isPrivileged) {
      vulnerabilitySql += ' AND target_id IN (SELECT id FROM targets WHERE created_by = ?)';
      vulnerabilityParams.push(req.user!.id);
    }

    if (targetId && targetId !== 'ALL') {
      vulnerabilitySql += ' AND target_id = ?';
      vulnerabilityParams.push(targetId);
    }
    if (dateFrom) {
      vulnerabilitySql += ' AND discovery_date >= ?';
      vulnerabilityParams.push(dateFrom);
    }
    if (dateTo) {
      vulnerabilitySql += ' AND discovery_date <= ?';
      vulnerabilityParams.push(dateTo);
    }

    let scanCountSql = 'SELECT COUNT(*) as count FROM scans WHERE 1=1';
    const scanCountParams: any[] = [];
    if (!isPrivileged) {
      scanCountSql += ' AND target_id IN (SELECT id FROM targets WHERE created_by = ?)';
      scanCountParams.push(req.user!.id);
    }

    const totalScans = await getOne<{ count: number }>(scanCountSql, scanCountParams);
    const vulns = await query(vulnerabilitySql, vulnerabilityParams);

    const totalFindings = vulns.length;
    const criticalFindings = vulns.filter((v) => v.severity === 'critical').length;
    const highFindings = vulns.filter((v) => v.severity === 'high').length;
    const mediumFindings = vulns.filter((v) => v.severity === 'medium').length;
    const lowFindings = vulns.filter((v) => v.severity === 'low').length;
    const infoFindings = vulns.filter((v) => v.severity === 'informational').length;
    const resolvedFindings = vulns.filter((v) => v.status === 'resolved').length;

    const retested = vulns.filter((v) => v.reproducibility_status === 'reproducible' || v.reproducibility_status === 'not_reproducible').length;
    const reproduced = vulns.filter((v) => v.reproducibility_status === 'reproducible').length;
    const reproducibilityRate = retested > 0 ? Math.round((reproduced / retested) * 100) : 0;

    const reviewed = vulns.filter((v) => v.validation_status === 'validated' || v.validation_status === 'rejected' || v.status === 'false_positive').length;
    const falsePositives = vulns.filter((v) => v.status === 'false_positive' || v.validation_status === 'rejected').length;
    const falsePositiveRate = reviewed > 0 ? Math.round((falsePositives / reviewed) * 100) : 0;

    const penalty = (criticalFindings * 15) + (highFindings * 8) + (mediumFindings * 4) + (lowFindings * 1);
    const securityScore = Math.max(10, Math.min(100, 100 - penalty));

    const severityBreakdown = [
      { name: 'Critical', severity: 'critical', count: criticalFindings, color: '#EF4444' },
      { name: 'High', severity: 'high', count: highFindings, color: '#F97316' },
      { name: 'Medium', severity: 'medium', count: mediumFindings, color: '#F59E0B' },
      { name: 'Low', severity: 'low', count: lowFindings, color: '#3B82F6' },
      { name: 'Info', severity: 'informational', count: infoFindings, color: '#06B6D4' }
    ];

    const categoryMap = new Map<string, number>();
    vulns.forEach((v) => {
      const cat = v.category.split(':')[0].trim();
      categoryMap.set(cat, (categoryMap.get(cat) || 0) + 1);
    });

    const categoryBreakdown = Array.from(categoryMap.entries()).map(([name, count]) => ({
      name,
      count,
      percentage: totalFindings > 0 ? Math.round((count / totalFindings) * 100) : 0
    })).sort((a, b) => b.count - a.count);

    const statusBreakdown = [
      { status: 'Open', count: vulns.filter((v) => v.status === 'open').length, color: '#EF4444' },
      { status: 'In Review', count: vulns.filter((v) => v.status === 'in_review').length, color: '#F59E0B' },
      { status: 'Confirmed', count: vulns.filter((v) => v.status === 'confirmed').length, color: '#8B5CF6' },
      { status: 'Resolved', count: vulns.filter((v) => v.status === 'resolved').length, color: '#10B981' },
      { status: 'False Positive', count: vulns.filter((v) => v.status === 'false_positive').length, color: '#64748B' }
    ];

    const targetComparison = targets.map((t) => {
      const targetVulns = vulns.filter((v) => v.target_id === t.id);
      return {
        id: t.id,
        name: t.name,
        environment: t.environment,
        riskScore: t.risk_score,
        totalFindings: targetVulns.length,
        criticalFindings: targetVulns.filter((v) => v.severity === 'critical').length
      };
    });

    res.json({
      success: true,
      data: {
        totalTargets: targets.length,
        totalScans: totalScans?.count || 0,
        totalFindings,
        criticalFindings,
        highFindings,
        mediumFindings,
        lowFindings,
        infoFindings,
        resolvedFindings,
        securityScore,
        findingsRetested: retested,
        reproducedFindings: reproduced,
        reproducibilityRate,
        findingsReviewed: reviewed,
        confirmedFalsePositives: falsePositives,
        falsePositiveRate,
        severityBreakdown,
        categoryBreakdown,
        statusBreakdown,
        targetComparison
      }
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get('/timeline', async (req: Request, res: Response): Promise<void> => {
  try {
    const rawTimeline = await query(`
      SELECT
        SUBSTR(s.start_time, 1, 10) as date,
        COUNT(DISTINCT s.id) as scans,
        COUNT(DISTINCT v.id) as findings
      FROM scans s
      LEFT JOIN vulnerabilities v ON DATE(v.discovery_date) = DATE(SUBSTR(s.start_time, 1, 10))
      GROUP BY SUBSTR(s.start_time, 1, 10)
      ORDER BY date ASC
      LIMIT 14
    `);

    // Format date string for display (e.g. "Oct 30")
    const formatted = rawTimeline.map((item) => {
      try {
        const d = new Date(item.date);
        const month = d.toLocaleString('en-US', { month: 'short' });
        const day = d.getDate();
        return {
          date: `${month} ${day}`,
          scans: Number(item.scans || 0),
          findings: Number(item.findings || 0)
        };
      } catch {
        return { date: item.date, scans: item.scans, findings: item.findings };
      }
    });

    res.json({ success: true, data: formatted });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
