export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'informational';

export type VulnerabilityStatus = 'open' | 'in_review' | 'confirmed' | 'resolved' | 'false_positive';

export type ReproducibilityStatus = 'reproducible' | 'not_reproducible' | 'needs_retest' | 'untested';

export type ValidationStatus = 'validated' | 'pending_validation' | 'rejected';

export type EnvironmentType = 'development' | 'staging' | 'production';

export type AuthorizationStatus = 'authorized' | 'pending' | 'unauthorized';

export interface Target {
  id: string;
  name: string;
  url: string;
  environment: EnvironmentType;
  description: string;
  authorizationStatus: AuthorizationStatus;
  authorizedBy: string;
  authorizationDate: string;
  lastScanDate: string | null;
  createdAt: string;
  riskScore: number; // 0 - 100 (100 = safe, 0 = critical risk)
  tags: string[];
  isDemo?: boolean;
  authorizationReference?: string | null;
  isArchived?: boolean;
  archivedAt?: string | null;
  previousAuthorizationStatus?: string | null;
}

export type ScanType = 'passive_quick' | 'full_passive' | 'headers_and_tls' | 'owasp_top10_audit' | 'api_security';

export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';

export interface ScanCheckResult {
  id: string;
  name: string;
  category: 'HTTP Headers' | 'TLS & SSL' | 'Cookie Attributes' | 'Information Exposure' | 'CORS & CSP' | 'Input Validation';
  status: 'passed' | 'warning' | 'failed' | 'skipped';
  description: string;
  evidenceSnippet?: string;
  cwe?: string;
}

export interface ScanLog {
  id: string;
  timestamp: string;
  level: 'info' | 'warn' | 'error' | 'success';
  message: string;
}

export interface MLAdvisoryPrediction {
  advisory_risk_level: 'Low Risk' | 'Medium Risk' | 'High Risk' | string;
  class_probabilities: Record<string, number>;
  features?: Record<string, number>;
  feature_columns?: string[];
  features_present_count?: number;
  features_missing_count?: number;
  model_name?: string;
  is_advisory?: boolean;
  note?: string;
}

export interface Scan {
  id: string;
  targetId: string;
  targetName: string;
  targetUrl: string;
  scanType: ScanType;
  status: ScanStatus;
  progress: number; // 0 - 100
  startTime: string;
  endTime: string | null;
  initiatedBy: string;
  findingsCount: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  checksRun: ScanCheckResult[];
  logs: ScanLog[];
  advisoryRiskPrediction?: MLAdvisoryPrediction | null;
  advisory_risk_prediction?: MLAdvisoryPrediction | null;
}

export interface Vulnerability {
  id: string;
  scanId?: string;
  targetId: string;
  targetName: string;
  name: string;
  severity: Severity;
  category: string;
  status: VulnerabilityStatus;
  discoveryDate: string;
  reproducibilityStatus: ReproducibilityStatus;
  validationStatus: ValidationStatus;
  affectedComponent: string;
  urlPath: string;
  parameter?: string;
  description: string;
  riskExplanation: string;
  reproductionSteps: string[];
  recommendedRemediation: string;
  cvssScore: number; // 0.0 - 10.0
  cwe: string;
  evidenceCount: number;
}

export type EvidenceType = 'screenshot' | 'http_log' | 'reproduction_script' | 'assessment_note' | 'har_file';

export interface Evidence {
  id: string;
  vulnerabilityId?: string;
  vulnerabilityName?: string;
  targetId: string;
  targetName: string;
  type: EvidenceType;
  title: string;
  description: string;
  timestamp: string;
  author: string;
  fileUrl?: string;
  contentPreview: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface AIAnalysisResult {
  id: string;
  vulnerabilityId?: string;
  vulnerabilityName?: string;
  query: string;
  title: string;
  simpleExplanation: string;
  potentialImpact: string[];
  recommendedRemediation: string[];
  validationSteps: string[];
  technicalSummary: string;
  attackVector: string;
  affectedLayers: string[];
  generatedAt: string;
}

export interface SecurityReport {
  id: string;
  title: string;
  targetId: string;
  targetName: string;
  targetUrl: string;
  assessmentDate: string;
  author: string;
  status: 'ready' | 'generating';
  format: 'pdf' | 'csv' | 'json';
  summary: {
    totalVulnerabilities: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    overallScore: number;
    executiveSummary: string;
    scope: string[];
  };
  createdAt: string;
}

export interface AnalyticsMetrics {
  totalTargets: number;
  totalScans: number;
  totalFindings: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  infoFindings: number;
  resolvedFindings: number;
  securityScore: number;
  
  // Specific requested formulas:
  // Reproducibility Rate = (Reproduced Findings / Findings Retested) * 100
  findingsRetested: number;
  reproducedFindings: number;
  reproducibilityRate: number;

  // False Positive Rate = (Confirmed False Positives / Total Findings Reviewed) * 100
  findingsReviewed: number;
  confirmedFalsePositives: number;
  falsePositiveRate: number;
}

export interface ScannerConfiguration {
  concurrency: number;
  timeoutSeconds: number;
  followRedirects: boolean;
  userAgent: string;
  rateLimitPerSec: number;
  passiveOnly: boolean;
  checkSecurityHeaders: boolean;
  checkTlsConfig: boolean;
  checkCookieAttributes: boolean;
  checkExposedFiles: boolean;
  checkCorsPolicies: boolean;
}

export interface UserProfile {
  name: string;
  email: string;
  role: string;
  organization: string;
  avatarUrl?: string;
}

export interface AppSettings {
  profile: UserProfile;
  theme: 'dark' | 'system';
  scanner: ScannerConfiguration;
  notifications: {
    emailAlerts: boolean;
    scanCompleted: boolean;
    criticalFound: boolean;
    weeklyDigest: boolean;
  };
  backend: {
    apiUrl: string;
    isConnected: boolean;
    lastPing?: string;
  };
}

export type ToastType = 'success' | 'error' | 'warning' | 'info';

export interface ToastItem {
  id: string;
  type: ToastType;
  title: string;
  message?: string;
  duration?: number;
}
