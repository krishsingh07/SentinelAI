import { AnalyticsMetrics, Vulnerability, Scan, Target } from '../types';
import { vulnerabilitiesService } from './vulnerabilitiesService';
import { scansService } from './scansService';
import { targetsService } from './targetsService';

export interface SeverityCount {
  name: string;
  count: number;
  color: string;
  severity: string;
}

export interface CategoryCount {
  name: string;
  count: number;
  percentage: number;
}

export interface ScanTimelinePoint {
  date: string;
  scans: number;
  findings: number;
}

export interface ResolutionMetrics {
  status: string;
  count: number;
  color: string;
}

export const analyticsService = {
  getMetrics: async (): Promise<AnalyticsMetrics> => {
    const [targets, scans, vulnerabilities] = await Promise.all([
      targetsService.getAll(),
      scansService.getAll(),
      vulnerabilitiesService.getAll()
    ]);

    const totalTargets = targets.length;
    const totalScans = scans.length;
    const totalFindings = vulnerabilities.length;

    const criticalFindings = vulnerabilities.filter(v => v.severity === 'critical').length;
    const highFindings = vulnerabilities.filter(v => v.severity === 'high').length;
    const mediumFindings = vulnerabilities.filter(v => v.severity === 'medium').length;
    const lowFindings = vulnerabilities.filter(v => v.severity === 'low').length;
    const infoFindings = vulnerabilities.filter(v => v.severity === 'informational').length;
    const resolvedFindings = vulnerabilities.filter(v => v.status === 'resolved').length;

    // Reproducibility Rate Calculation:
    // Formula: (Reproduced Findings / Findings Retested) * 100
    // Retested findings are those with reproducibilityStatus in ['reproducible', 'not_reproducible']
    const findingsRetested = vulnerabilities.filter(
      v => v.reproducibilityStatus === 'reproducible' || v.reproducibilityStatus === 'not_reproducible'
    ).length;

    const reproducedFindings = vulnerabilities.filter(
      v => v.reproducibilityStatus === 'reproducible'
    ).length;

    const reproducibilityRate = findingsRetested > 0
      ? Math.round((reproducedFindings / findingsRetested) * 100)
      : 0;

    // False Positive Rate Calculation:
    // Formula: (Confirmed False Positives / Total Findings Reviewed) * 100
    // Reviewed findings are those with validationStatus in ['validated', 'rejected'] or status === 'false_positive'
    const reviewedFindings = vulnerabilities.filter(
      v => v.validationStatus === 'validated' || v.validationStatus === 'rejected' || v.status === 'false_positive'
    ).length;

    const confirmedFalsePositives = vulnerabilities.filter(
      v => v.status === 'false_positive' || v.validationStatus === 'rejected'
    ).length;

    const falsePositiveRate = reviewedFindings > 0
      ? Math.round((confirmedFalsePositives / reviewedFindings) * 100)
      : 0;

    // Calculate enterprise security score (0 to 100)
    // Penalty deductions: Critical: -15, High: -8, Medium: -4, Low: -1
    const penalty = (criticalFindings * 15) + (highFindings * 8) + (mediumFindings * 4) + (lowFindings * 1);
    const securityScore = Math.max(10, Math.min(100, 100 - penalty));

    return {
      totalTargets,
      totalScans,
      totalFindings,
      criticalFindings,
      highFindings,
      mediumFindings,
      lowFindings,
      infoFindings,
      resolvedFindings,
      securityScore,
      findingsRetested,
      reproducedFindings,
      reproducibilityRate,
      findingsReviewed: reviewedFindings,
      confirmedFalsePositives,
      falsePositiveRate
    };
  },

  getSeverityBreakdown: async (): Promise<SeverityCount[]> => {
    const list = await vulnerabilitiesService.getAll();
    return [
      { name: 'Critical', severity: 'critical', count: list.filter(v => v.severity === 'critical').length, color: '#EF4444' },
      { name: 'High', severity: 'high', count: list.filter(v => v.severity === 'high').length, color: '#F97316' },
      { name: 'Medium', severity: 'medium', count: list.filter(v => v.severity === 'medium').length, color: '#F59E0B' },
      { name: 'Low', severity: 'low', count: list.filter(v => v.severity === 'low').length, color: '#3B82F6' },
      { name: 'Info', severity: 'informational', count: list.filter(v => v.severity === 'informational').length, color: '#06B6D4' }
    ];
  },

  getCategoryBreakdown: async (): Promise<CategoryCount[]> => {
    const list = await vulnerabilitiesService.getAll();
    const map = new Map<string, number>();

    list.forEach(v => {
      // simplify category string for chart display
      const catKey = v.category.split(':')[0].trim();
      map.set(catKey, (map.get(catKey) || 0) + 1);
    });

    const total = list.length || 1;
    return Array.from(map.entries())
      .map(([name, count]) => ({
        name,
        count,
        percentage: Math.round((count / total) * 100)
      }))
      .sort((a, b) => b.count - a.count);
  },

  getStatusBreakdown: async (): Promise<ResolutionMetrics[]> => {
    const list = await vulnerabilitiesService.getAll();
    return [
      { status: 'Open', count: list.filter(v => v.status === 'open').length, color: '#EF4444' },
      { status: 'In Review', count: list.filter(v => v.status === 'in_review').length, color: '#F59E0B' },
      { status: 'Confirmed', count: list.filter(v => v.status === 'confirmed').length, color: '#8B5CF6' },
      { status: 'Resolved', count: list.filter(v => v.status === 'resolved').length, color: '#10B981' },
      { status: 'False Positive', count: list.filter(v => v.status === 'false_positive').length, color: '#64748B' }
    ];
  },

  getScanTimeline: async (): Promise<ScanTimelinePoint[]> => {
    return [
      { date: 'Oct 24', scans: 1, findings: 2 },
      { date: 'Oct 25', scans: 2, findings: 4 },
      { date: 'Oct 26', scans: 1, findings: 1 },
      { date: 'Oct 27', scans: 3, findings: 6 },
      { date: 'Oct 28', scans: 2, findings: 3 },
      { date: 'Oct 29', scans: 4, findings: 7 },
      { date: 'Oct 30', scans: 3, findings: 5 }
    ];
  }
};
