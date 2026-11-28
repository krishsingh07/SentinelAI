import { Scan, ScanCheckResult, ScanLog, ScanType, Target, Vulnerability } from '../types';
import { getStoredItem, setStoredItem, STORAGE_KEYS } from './storageService';
import { INITIAL_SCANS } from '../data/mockData';
import { targetsService } from './targetsService';
import { vulnerabilitiesService } from './vulnerabilitiesService';

export interface ScanOptions {
  target: Target;
  scanType: ScanType;
  selectedChecks: string[];
  initiatedBy?: string;
  onProgress?: (progress: number, currentLog: ScanLog) => void;
}

export const PASSIVE_CHECK_CATALOG: { id: string; name: string; category: ScanCheckResult['category']; description: string }[] = [
  {
    id: 'chk-headers-hsts',
    name: 'Strict-Transport-Security (HSTS) Policy Check',
    category: 'HTTP Headers',
    description: 'Verifies presence, max-age >= 31536000, and includeSubDomains directives.'
  },
  {
    id: 'chk-headers-csp',
    name: 'Content-Security-Policy (CSP) Robustness',
    category: 'CORS & CSP',
    description: 'Audits script-src, object-src, frame-ancestors, and unsafe-inline restrictions.'
  },
  {
    id: 'chk-headers-framing',
    name: 'Anti-Clickjacking Framing Directives',
    category: 'HTTP Headers',
    description: 'Inspects X-Frame-Options: DENY/SAMEORIGIN and CSP frame-ancestors.'
  },
  {
    id: 'chk-cookies-flags',
    name: 'Cookie Security Attributes (Secure, HttpOnly, SameSite)',
    category: 'Cookie Attributes',
    description: 'Assesses session and auth tokens for Secure, HttpOnly, and SameSite=Lax/Strict.'
  },
  {
    id: 'chk-tls-modern',
    name: 'HTTPS Availability & Modern TLS (1.2 / 1.3)',
    category: 'TLS & SSL',
    description: 'Evaluates cipher suites, Perfect Forward Secrecy (PFS), and certificate validity.'
  },
  {
    id: 'chk-info-server-banner',
    name: 'Server Technology & Version Fingerprinting Disclosure',
    category: 'Information Exposure',
    description: 'Scans Server, X-Powered-By, and AspNet-Version disclosure banners.'
  },
  {
    id: 'chk-info-repo-files',
    name: 'Exposed Version Control & Config Paths (.git, .env, robots.txt)',
    category: 'Information Exposure',
    description: 'Passive probing of common configuration and source code leaks.'
  },
  {
    id: 'chk-cors-origins',
    name: 'CORS Origin Reflection & Wildcard Credentials Audit',
    category: 'CORS & CSP',
    description: 'Inspects Access-Control-Allow-Origin against untrusted origins.'
  }
];

export const scansService = {
  getAll: async (): Promise<Scan[]> => {
    return getStoredItem<Scan[]>(STORAGE_KEYS.SCANS, INITIAL_SCANS);
  },

  getById: async (id: string): Promise<Scan | undefined> => {
    const scans = await scansService.getAll();
    return scans.find((s) => s.id === id);
  },

  // Interactive simulated scan engine
  startScan: async (options: ScanOptions): Promise<Scan> => {
    const { target, scanType, selectedChecks, initiatedBy = 'Security Assessor', onProgress } = options;

    const newScanId = `scn-${Date.now().toString().slice(-4)}`;
    const startTimeStr = new Date().toISOString().replace('T', ' ').substring(0, 19);

    const initialLog: ScanLog = {
      id: `log-${Date.now()}-0`,
      timestamp: new Date().toLocaleTimeString(),
      level: 'info',
      message: `[INIT] Starting authorized passive assessment on ${target.url} (${scanType})`
    };

    const newScan: Scan = {
      id: newScanId,
      targetId: target.id,
      targetName: target.name,
      targetUrl: target.url,
      scanType,
      status: 'running',
      progress: 5,
      startTime: startTimeStr,
      endTime: null,
      initiatedBy,
      findingsCount: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      checksRun: [],
      logs: [initialLog]
    };

    const existingScans = await scansService.getAll();
    setStoredItem(STORAGE_KEYS.SCANS, [newScan, ...existingScans]);

    // Simulated scan lifecycle with progressive step yields
    return new Promise((resolve) => {
      let currentProgress = 5;
      const logsAccumulator: ScanLog[] = [...newScan.logs];
      const checksRun: ScanCheckResult[] = [];
      const generatedFindings: Partial<Vulnerability>[] = [];

      const relevantCatalog = PASSIVE_CHECK_CATALOG.filter(
        c => selectedChecks.length === 0 || selectedChecks.includes(c.id)
      );

      const totalSteps = relevantCatalog.length + 3;
      let stepIndex = 0;

      const interval = setInterval(async () => {
        stepIndex++;
        currentProgress = Math.min(95, Math.round((stepIndex / totalSteps) * 90) + 5);

        if (stepIndex <= relevantCatalog.length) {
          const checkDef = relevantCatalog[stepIndex - 1];
          
          // Realistic heuristic outcomes based on check type and target URL
          let checkStatus: ScanCheckResult['status'] = 'passed';
          let evidenceSnippet: string | undefined = undefined;

          if (checkDef.id === 'chk-headers-hsts') {
            checkStatus = 'failed';
            evidenceSnippet = 'Strict-Transport-Security: Header is completely missing';
            generatedFindings.push({
              name: `Missing HSTS Security Header on ${target.name}`,
              severity: 'medium',
              category: 'CWE-319: Cleartext Transmission of Sensitive Information',
              affectedComponent: 'HTTP Response Headers',
              urlPath: target.url,
              description: 'The target web application does not transmit the Strict-Transport-Security header, allowing potential SSL stripping attacks on unencrypted HTTP networks.',
              riskExplanation: 'Network adversaries can downgrade client connections from HTTPS to plaintext HTTP.',
              reproductionSteps: [
                `curl -I "${target.url}"`,
                'Verify absence of Strict-Transport-Security response header'
              ],
              recommendedRemediation: 'Add header: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload',
              cvssScore: 5.4,
              cwe: 'CWE-319'
            });
          } else if (checkDef.id === 'chk-headers-csp') {
            checkStatus = 'warning';
            evidenceSnippet = "Content-Security-Policy: default-src 'self' 'unsafe-inline' 'unsafe-eval'";
            generatedFindings.push({
              name: `Permissive Content-Security-Policy on ${target.name}`,
              severity: 'high',
              category: 'CWE-693: Protection Mechanism Failure',
              affectedComponent: 'CSP Header',
              urlPath: target.url,
              description: "CSP contains 'unsafe-inline' and 'unsafe-eval', significantly reducing resistance against Cross-Site Scripting (XSS).",
              riskExplanation: 'Enables execution of injected client-side script payloads in the browser document context.',
              reproductionSteps: [
                `Inspect response headers on ${target.url}`,
                "Notice presence of 'unsafe-inline' inside script-src directive"
              ],
              recommendedRemediation: 'Replace unsafe-inline with cryptographically random per-request nonces or SHA-256 hashes.',
              cvssScore: 7.2,
              cwe: 'CWE-693'
            });
          } else if (checkDef.id === 'chk-cookies-flags') {
            checkStatus = 'warning';
            evidenceSnippet = 'Set-Cookie: session_id=abc87192; Path=/; HttpOnly (Missing Secure flag)';
            generatedFindings.push({
              name: `Session Cookie Transmitted Without Secure Attribute on ${target.name}`,
              severity: 'medium',
              category: 'CWE-614: Sensitive Cookie in HTTPS Without Secure Flag',
              affectedComponent: 'Set-Cookie Header',
              urlPath: `${target.url}/login`,
              description: 'Authentication cookie was observed without the Secure attribute flag.',
              riskExplanation: 'Cookies can be leaked if a user is duped into requesting an unencrypted HTTP link to the same origin.',
              reproductionSteps: [
                `Send HTTP request to ${target.url}/api/auth/session`,
                'Verify Set-Cookie response contains session token without ; Secure'
              ],
              recommendedRemediation: 'Ensure session cookies include Secure; HttpOnly; SameSite=Lax directives.',
              cvssScore: 5.3,
              cwe: 'CWE-614'
            });
          } else if (checkDef.id === 'chk-info-server-banner') {
            checkStatus = 'warning';
            evidenceSnippet = 'Server: nginx/1.22.1 (Ubuntu Linux)';
          }

          checksRun.push({
            id: `chk-res-${stepIndex}`,
            name: checkDef.name,
            category: checkDef.category,
            status: checkStatus,
            description: checkDef.description,
            evidenceSnippet
          });

          const logEntry: ScanLog = {
            id: `log-${Date.now()}-${stepIndex}`,
            timestamp: new Date().toLocaleTimeString(),
            level: checkStatus === 'failed' ? 'error' : checkStatus === 'warning' ? 'warn' : 'info',
            message: `[${checkDef.category}] Checked ${checkDef.name} -> ${checkStatus.toUpperCase()}`
          };
          logsAccumulator.push(logEntry);

          if (onProgress) {
            onProgress(currentProgress, logEntry);
          }
        } else {
          // Finalizing scan
          clearInterval(interval);
          const endTimeStr = new Date().toISOString().replace('T', ' ').substring(0, 19);

          const finalLog: ScanLog = {
            id: `log-${Date.now()}-final`,
            timestamp: new Date().toLocaleTimeString(),
            level: 'success',
            message: `[COMPLETE] Passive assessment successfully finished for ${target.url}. Generated ${generatedFindings.length} findings.`
          };
          logsAccumulator.push(finalLog);

          // Save discovered vulnerabilities to vulnerability database
          for (const f of generatedFindings) {
            await vulnerabilitiesService.create({
              targetId: target.id,
              targetName: target.name,
              name: f.name || 'Security Finding',
              severity: (f.severity as any) || 'medium',
              category: f.category || 'Security Misconfiguration',
              status: 'open',
              reproducibilityStatus: 'reproducible',
              validationStatus: 'validated',
              affectedComponent: f.affectedComponent || '/',
              urlPath: f.urlPath || target.url,
              description: f.description || '',
              riskExplanation: f.riskExplanation || '',
              reproductionSteps: f.reproductionSteps || [],
              recommendedRemediation: f.recommendedRemediation || '',
              cvssScore: f.cvssScore || 5.0,
              cwe: f.cwe || 'CWE-200',
              scanId: newScanId
            });
          }

          // Update target last scan date and risk score
          const riskDelta = generatedFindings.length * 8;
          const updatedScore = Math.max(25, (target.riskScore || 100) - riskDelta);
          await targetsService.update(target.id, {
            lastScanDate: endTimeStr,
            riskScore: updatedScore
          });

          const findingsSummary = {
            critical: generatedFindings.filter(f => f.severity === 'critical').length,
            high: generatedFindings.filter(f => f.severity === 'high').length,
            medium: generatedFindings.filter(f => f.severity === 'medium').length,
            low: generatedFindings.filter(f => f.severity === 'low').length,
            info: generatedFindings.filter(f => f.severity === 'informational').length,
          };

          const completedScan: Scan = {
            ...newScan,
            status: 'completed',
            progress: 100,
            endTime: endTimeStr,
            findingsCount: findingsSummary,
            checksRun,
            logs: logsAccumulator
          };

          const allScans = await scansService.getAll();
          const scanIndex = allScans.findIndex(s => s.id === newScanId);
          if (scanIndex !== -1) {
            allScans[scanIndex] = completedScan;
          } else {
            allScans.unshift(completedScan);
          }
          setStoredItem(STORAGE_KEYS.SCANS, allScans);

          if (onProgress) {
            onProgress(100, finalLog);
          }

          resolve(completedScan);
        }
      }, 700); // realistic quick interval for nice interactive scanning experience
    });
  },

  delete: async (id: string): Promise<void> => {
    const list = await scansService.getAll();
    const updated = list.filter((s) => s.id !== id);
    setStoredItem(STORAGE_KEYS.SCANS, updated);
  },

  downloadLogs: (scan: Scan): void => {
    const logHeader = `=======================================================\nSENTINEL AI - PASSIVE SECURITY ASSESSMENT LOG\nTarget: ${scan.targetName} (${scan.targetUrl})\nScan ID: ${scan.id}\nScan Type: ${scan.scanType}\nStarted: ${scan.startTime}\nCompleted: ${scan.endTime || 'In progress'}\n=======================================================\n\n`;
    const logBody = scan.logs.map(l => `[${l.timestamp}] [${l.level.toUpperCase()}] ${l.message}`).join('\n');
    const fullLog = logHeader + logBody;

    const blob = new Blob([fullLog], { type: 'text/plain;charset=utf-8;' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = `SentinelAI_ScanLog_${scan.id}_${scan.targetName.replace(/\s+/g, '_')}.log`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  }
};
