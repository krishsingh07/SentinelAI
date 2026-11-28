import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import { SecurityReport, Vulnerability, Target } from '../types';
import { getStoredItem, setStoredItem, STORAGE_KEYS } from './storageService';
import { INITIAL_REPORTS } from '../data/mockData';
import { vulnerabilitiesService } from './vulnerabilitiesService';
import { targetsService } from './targetsService';

export const reportsService = {
  getAll: async (): Promise<SecurityReport[]> => {
    return getStoredItem<SecurityReport[]>(STORAGE_KEYS.REPORTS, INITIAL_REPORTS);
  },

  getById: async (id: string): Promise<SecurityReport | undefined> => {
    const list = await reportsService.getAll();
    return list.find((r) => r.id === id);
  },

  create: async (params: {
    title: string;
    targetId: string;
    author: string;
    format: 'pdf' | 'csv' | 'json';
  }): Promise<SecurityReport> => {
    const target = await targetsService.getById(params.targetId);
    if (!target) throw new Error('Target not found');

    const allVulns = await vulnerabilitiesService.getAll();
    const targetVulns = allVulns.filter(v => v.targetId === params.targetId);

    const critical = targetVulns.filter(v => v.severity === 'critical').length;
    const high = targetVulns.filter(v => v.severity === 'high').length;
    const medium = targetVulns.filter(v => v.severity === 'medium').length;
    const low = targetVulns.filter(v => v.severity === 'low').length;
    const info = targetVulns.filter(v => v.severity === 'informational').length;

    const penalty = (critical * 20) + (high * 10) + (medium * 5) + (low * 2);
    const overallScore = Math.max(15, 100 - penalty);

    const newReport: SecurityReport = {
      id: `rep-${Date.now().toString().slice(-4)}`,
      title: params.title,
      targetId: target.id,
      targetName: target.name,
      targetUrl: target.url,
      assessmentDate: new Date().toISOString().split('T')[0],
      author: params.author || 'SentinelAI Assessor',
      status: 'ready',
      format: params.format,
      summary: {
        totalVulnerabilities: targetVulns.length,
        critical,
        high,
        medium,
        low,
        info,
        overallScore,
        executiveSummary: `This report summarizes ${targetVulns.length} finding record(s) currently stored for ${target.name} as of ${new Date().toLocaleDateString()}. Stored records may include demonstration data; this report does not establish that a live assessment was performed or independently verify the findings.`,
        scope: [target.url]
      },
      createdAt: new Date().toISOString().replace('T', ' ').substring(0, 16)
    };

    const list = await reportsService.getAll();
    const updated = [newReport, ...list];
    setStoredItem(STORAGE_KEYS.REPORTS, updated);
    return newReport;
  },

  delete: async (id: string): Promise<void> => {
    const list = await reportsService.getAll();
    const updated = list.filter(r => r.id !== id);
    setStoredItem(STORAGE_KEYS.REPORTS, updated);
  },

  /**
   * Generates and downloads a real, beautifully formatted cybersecurity assessment PDF report.
   */
  exportToPDF: async (report: SecurityReport): Promise<void> => {
    const doc = new jsPDF({
      orientation: 'portrait',
      unit: 'mm',
      format: 'a4'
    });

    const allVulns = await vulnerabilitiesService.getAll();
    const targetVulns = allVulns.filter(v => v.targetId === report.targetId);

    // Header styling - Dark Navy Enterprise Banner
    doc.setFillColor(10, 15, 29); // #0A0F1D
    doc.rect(0, 0, 210, 42, 'F');

    // Title & Logo
    doc.setTextColor(255, 255, 255);
    doc.setFontSize(20);
    doc.setFont('helvetica', 'bold');
    doc.text('SENTINEL AI', 14, 18);

    doc.setFontSize(10);
    doc.setFont('helvetica', 'normal');
    doc.setTextColor(148, 163, 184); // Slate 400
    doc.text('Web Application Security Assessment Platform | Enterprise Report', 14, 26);
    doc.text(`Report Ref: ${report.id}  |  Generated: ${report.createdAt}`, 14, 33);

    // Target Details Box
    doc.setFillColor(248, 250, 252);
    doc.roundedRect(14, 48, 182, 34, 3, 3, 'F');
    doc.setDrawColor(226, 232, 240);
    doc.roundedRect(14, 48, 182, 34, 3, 3, 'S');

    doc.setTextColor(15, 23, 42);
    doc.setFontSize(11);
    doc.setFont('helvetica', 'bold');
    doc.text(`Assessment Target: ${report.targetName}`, 18, 56);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    doc.text(`Target URL: ${report.targetUrl}`, 18, 63);
    doc.text(`Assessor: ${report.author}  |  Assessment Date: ${report.assessmentDate}`, 18, 70);
    doc.text(`Overall Security Posture Score: ${report.summary.overallScore}/100`, 18, 77);

    // Executive Summary
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text('1. Executive Summary', 14, 92);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(9.5);
    doc.setTextColor(51, 65, 85);
    const splitExecutive = doc.splitTextToSize(report.summary.executiveSummary, 182);
    doc.text(splitExecutive, 14, 99);

    // Severity Breakdown Summary
    let startY = 114;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text('2. Severity Breakdown', 14, startY);

    const summaryData = [
      ['Critical', String(report.summary.critical), 'Immediate risk of remote breach or total data loss'],
      ['High', String(report.summary.high), 'Significant risk to customer session or API boundary'],
      ['Medium', String(report.summary.medium), 'Configuration or transmission hardening gap'],
      ['Low / Info', String(report.summary.low + report.summary.info), 'Informational or defense-in-depth best practice'],
      ['Total Findings', String(report.summary.totalVulnerabilities), 'Combined discovered issues requiring tracking']
    ];

    autoTable(doc, {
      startY: startY + 5,
      head: [['Severity Tier', 'Count', 'Risk Profile']],
      body: summaryData,
      theme: 'grid',
      headStyles: { fillColor: [30, 41, 59], textColor: [255, 255, 255], fontStyle: 'bold' },
      styles: { fontSize: 8.5, cellPadding: 2.5 }
    });

    // Vulnerability Details Table
    const lastY = (doc as any).lastAutoTable?.finalY || 160;
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text('3. Detailed Security Findings & Remediation', 14, lastY + 12);

    const tableRows = targetVulns.map(v => [
      v.name,
      v.severity.toUpperCase(),
      v.cwe,
      v.affectedComponent,
      v.recommendedRemediation.length > 60 ? v.recommendedRemediation.substring(0, 60) + '...' : v.recommendedRemediation
    ]);

    autoTable(doc, {
      startY: lastY + 16,
      head: [['Vulnerability', 'Severity', 'CWE', 'Affected Component', 'Remediation']],
      body: tableRows,
      theme: 'striped',
      headStyles: { fillColor: [59, 130, 246], textColor: [255, 255, 255], fontStyle: 'bold' },
      styles: { fontSize: 8, cellPadding: 2.5 },
      columnStyles: {
        0: { cellWidth: 42 },
        1: { cellWidth: 22, fontStyle: 'bold' },
        2: { cellWidth: 22 },
        3: { cellWidth: 40 },
        4: { cellWidth: 56 }
      }
    });

    // Footer
    const pageCount = (doc as any).internal.getNumberOfPages();
    for (let i = 1; i <= pageCount; i++) {
      doc.setPage(i);
      doc.setFontSize(8);
      doc.setTextColor(148, 163, 184);
      doc.text(
        `Confidential — Generated by SentinelAI Security Assessment Platform | Page ${i} of ${pageCount}`,
        14,
        287
      );
    }

    doc.save(`SentinelAI_Security_Report_${report.targetName.replace(/\s+/g, '_')}_${report.assessmentDate}.pdf`);
  },

  /**
   * Generates and triggers real CSV download of security assessment findings.
   */
  exportToCSV: async (report: SecurityReport): Promise<void> => {
    const allVulns = await vulnerabilitiesService.getAll();
    const targetVulns = allVulns.filter(v => v.targetId === report.targetId);
    const vulnsToExport = targetVulns;

    const headers = [
      'Finding ID',
      'Vulnerability Name',
      'Severity',
      'CVSS Score',
      'CWE',
      'Target Name',
      'Target URL',
      'Affected Component',
      'Status',
      'Reproducibility',
      'Validation Status',
      'Discovery Date',
      'Description',
      'Recommended Remediation'
    ];

    const escapeCSV = (str: string | number | undefined | null) => {
      if (str === undefined || str === null) return '""';
      const escaped = String(str).replace(/"/g, '""');
      return `"${escaped}"`;
    };

    const rows = vulnsToExport.map(v => [
      escapeCSV(v.id),
      escapeCSV(v.name),
      escapeCSV(v.severity),
      escapeCSV(v.cvssScore),
      escapeCSV(v.cwe),
      escapeCSV(v.targetName),
      escapeCSV(v.urlPath),
      escapeCSV(v.affectedComponent),
      escapeCSV(v.status),
      escapeCSV(v.reproducibilityStatus),
      escapeCSV(v.validationStatus),
      escapeCSV(v.discoveryDate),
      escapeCSV(v.description),
      escapeCSV(v.recommendedRemediation)
    ]);

    const csvContent = [headers.map(h => `"${h}"`).join(','), ...rows.map(r => r.join(','))].join('\r\n');

    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    const url = URL.createObjectURL(blob);
    link.setAttribute('href', url);
    link.setAttribute('download', `SentinelAI_Findings_${report.targetName.replace(/\s+/g, '_')}_${report.assessmentDate}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }
};
