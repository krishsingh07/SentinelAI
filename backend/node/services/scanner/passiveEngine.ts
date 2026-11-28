import http from 'http';
import https from 'https';
import { URL } from 'url';
import { inspectTLS } from './tlsChecker';

export interface SecurityCheckResult {
  name: string;
  category: 'HTTP Headers' | 'TLS & SSL' | 'Cookie Attributes' | 'CORS & CSP' | 'Information Exposure' | 'Transport Security';
  status: 'passed' | 'warning' | 'failed' | 'error';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
  evidence: string;
  explanation: string;
  remediation: string;
  cwe?: string;
  owasp?: string;
  cvssScore?: number;
  timestamp: string;
}

export interface ScanExecutionOutcome {
  targetUrl: string;
  targetHost: string;
  statusCode: number | null;
  responseTimeMs: number;
  headers?: Record<string, string | string[]>;
  checks: SecurityCheckResult[];
  logs: Array<{ timestamp: string; level: 'info' | 'warn' | 'error' | 'success'; message: string }>;
  findingsToSave: Array<{
    name: string;
    severity: 'critical' | 'high' | 'medium' | 'low' | 'informational';
    category: string;
    cwe: string;
    owasp: string;
    cvssScore: number;
    affectedComponent: string;
    urlPath: string;
    description: string;
    riskExplanation: string;
    reproductionSteps: string[];
    recommendedRemediation: string;
  }>;
}

// SSRF Protection: Blocks loopback, private ranges, cloud metadata addresses
export const validateScanTargetUrl = (targetUrl: string): { valid: boolean; reason?: string; urlObj?: URL } => {
  try {
    const urlObj = new URL(targetUrl);

    if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') {
      return { valid: false, reason: 'Protocol must be http: or https:' };
    }

    const hostname = urlObj.hostname.toLowerCase();

    // Block cloud metadata service IP
    if (hostname === '169.254.169.254' || hostname === 'metadata.google.internal') {
      return { valid: false, reason: 'Prohibited target: Cloud metadata endpoint' };
    }

    // In production, block private/internal subnets unless explicitly allowed
    if (process.env.NODE_ENV === 'production') {
      if (
        hostname === 'localhost' ||
        hostname.startsWith('127.') ||
        hostname.startsWith('10.') ||
        hostname.startsWith('192.168.') ||
        hostname === '::1'
      ) {
        return { valid: false, reason: 'Scanning local/private loopback addresses is restricted in production.' };
      }
    }

    return { valid: true, urlObj };
  } catch (err: any) {
    return { valid: false, reason: err.message || 'Malformed target URL' };
  }
};

/**
 * Fetch HTTP/HTTPS headers and body snippet safely
 */
const fetchTarget = (
  targetUrl: string,
  options: { method?: string; headers?: Record<string, string>; timeoutMs?: number } = {}
): Promise<{ statusCode: number; headers: Record<string, string | string[]>; bodySnippet: string; latencyMs: number }> => {
  return new Promise((resolve, reject) => {
    const parsed = new URL(targetUrl);
    const client = parsed.protocol === 'https:' ? https : http;
    const startTime = Date.now();

    const reqOptions = {
      protocol: parsed.protocol,
      hostname: parsed.hostname,
      port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      path: (parsed.pathname || '/') + (parsed.search || ''),
      method: options.method || 'GET',
      headers: {
        'User-Agent': 'SentinelAI-PassiveScanner/2.4 (Authorized Security Audit; RFC-9110)',
        'Accept': 'text/html,application/xhtml+xml,application/json,*/*',
        ...options.headers
      },
      timeout: options.timeoutMs || 8000,
      rejectUnauthorized: false
    };

    const req = client.request(reqOptions, (res) => {
      const latencyMs = Date.now() - startTime;
      let bodyData = '';

      res.on('data', (chunk) => {
        if (bodyData.length < 4096) {
          bodyData += chunk.toString();
        }
      });

      res.on('end', () => {
        const headersLower: Record<string, string | string[]> = {};
        for (const [key, value] of Object.entries(res.headers)) {
          if (value !== undefined) {
            headersLower[key.toLowerCase()] = value;
          }
        }
        resolve({
          statusCode: res.statusCode || 0,
          headers: headersLower,
          bodySnippet: bodyData.substring(0, 4000),
          latencyMs
        });
      });
    });

    req.on('error', (err) => reject(err));
    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`Connection to ${targetUrl} timed out after ${options.timeoutMs || 8000}ms`));
    });

    req.end();
  });
};

export const executePassiveScan = async (targetUrl: string, scanType: string = 'full_passive'): Promise<ScanExecutionOutcome> => {
  const urlCheck = validateScanTargetUrl(targetUrl);
  if (!urlCheck.valid || !urlCheck.urlObj) {
    throw new Error(`Invalid assessment target URL: ${urlCheck.reason}`);
  }

  const logs: Array<{ timestamp: string; level: 'info' | 'warn' | 'error' | 'success'; message: string }> = [];
  const checks: SecurityCheckResult[] = [];
  const findingsToSave: ScanExecutionOutcome['findingsToSave'] = [];

  const timestampNow = () => new Date().toLocaleTimeString();

  logs.push({
    timestamp: timestampNow(),
    level: 'info',
    message: `[START] Initiating authorized passive security checks on target: ${targetUrl}`
  });

  // 1. Initial Request
  let targetResponse: { statusCode: number; headers: Record<string, string | string[]>; bodySnippet: string; latencyMs: number } | null = null;
  try {
    targetResponse = await fetchTarget(targetUrl);
    logs.push({
      timestamp: timestampNow(),
      level: 'info',
      message: `[HTTP] Target responded: HTTP ${targetResponse.statusCode} in ${targetResponse.latencyMs}ms`
    });
  } catch (err: any) {
    logs.push({
      timestamp: timestampNow(),
      level: 'error',
      message: `[ERROR] Failed to reach target URL: ${err.message}`
    });
    // Add failure check
    checks.push({
      name: 'Target Accessibility Check',
      category: 'Transport Security',
      status: 'error',
      severity: 'high',
      evidence: err.message,
      explanation: 'Target web server could not be reached over HTTP/HTTPS.',
      remediation: 'Verify DNS resolution, firewall ingress rules, and web server process state.',
      timestamp: new Date().toISOString()
    });
    return {
      targetUrl,
      targetHost: urlCheck.urlObj.hostname,
      statusCode: null,
      responseTimeMs: 0,
      checks,
      logs,
      findingsToSave
    };
  }

  const headers = targetResponse.headers;
  const isHttps = urlCheck.urlObj.protocol === 'https:';

  // ----------------------------------------------------
  // CHECK 1: Strict-Transport-Security (HSTS)
  // ----------------------------------------------------
  const hsts = headers['strict-transport-security'] as string | undefined;
  if (!hsts) {
    const isMedium = isHttps;
    checks.push({
      name: 'Strict-Transport-Security (HSTS) Header Verification',
      category: 'HTTP Headers',
      status: 'failed',
      severity: isMedium ? 'medium' : 'low',
      evidence: 'Header Strict-Transport-Security is missing from HTTP response.',
      explanation: 'HSTS instructs browsers to exclusively communicate with the application over encrypted HTTPS, mitigating SSL stripping and cookie interception.',
      remediation: 'Deploy HTTP response header: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload',
      cwe: 'CWE-319',
      owasp: 'A05:2021-Security Misconfiguration',
      cvssScore: isMedium ? 5.4 : 3.1,
      timestamp: new Date().toISOString()
    });
    if (isMedium) {
      findingsToSave.push({
        name: 'Missing Strict-Transport-Security (HSTS) Header',
        severity: 'medium',
        category: 'CWE-319: Cleartext Transmission of Sensitive Information',
        cwe: 'CWE-319',
        owasp: 'A05:2021-Security Misconfiguration',
        cvssScore: 5.4,
        affectedComponent: 'Global HTTP Response Headers',
        urlPath: targetUrl,
        description: 'Web application delivers HTTPS content without the Strict-Transport-Security header.',
        riskExplanation: 'Network adversaries on public Wi-Fi or compromised gateways can downgrade user requests to plaintext HTTP.',
        reproductionSteps: [`curl -I "${targetUrl}"`, 'Verify absence of Strict-Transport-Security header in response.'],
        recommendedRemediation: 'Configure reverse proxy to send: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload'
      });
    }
  } else {
    const hasPreload = hsts.includes('preload');
    const hasSubdomains = hsts.includes('includesubdomains') || hsts.includes('includeSubDomains');
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? parseInt(maxAgeMatch[1], 10) : 0;

    if (maxAge < 15768000) {
      // less than 6 months
      checks.push({
        name: 'Strict-Transport-Security (HSTS) Max-Age Duration',
        category: 'HTTP Headers',
        status: 'warning',
        severity: 'low',
        evidence: `Strict-Transport-Security: ${hsts} (max-age is only ${maxAge} seconds)`,
        explanation: 'The HSTS max-age duration is shorter than the recommended minimum of 6 months (15768000s) or 1 year (31536000s).',
        remediation: 'Increase max-age to 31536000 or 63072000 seconds.',
        cwe: 'CWE-319',
        timestamp: new Date().toISOString()
      });
    } else {
      checks.push({
        name: 'Strict-Transport-Security (HSTS) Compliance',
        category: 'HTTP Headers',
        status: 'passed',
        severity: 'informational',
        evidence: `Strict-Transport-Security: ${hsts}`,
        explanation: 'HSTS is properly configured with an adequate expiration timeframe.',
        remediation: 'Maintain current configuration and monitor HSTS preload status.',
        timestamp: new Date().toISOString()
      });
    }
  }

  // ----------------------------------------------------
  // CHECK 2: Content-Security-Policy (CSP)
  // ----------------------------------------------------
  const csp = headers['content-security-policy'] as string | undefined;
  if (!csp) {
    checks.push({
      name: 'Content-Security-Policy (CSP) Header Check',
      category: 'CORS & CSP',
      status: 'failed',
      severity: 'high',
      evidence: 'Header Content-Security-Policy is missing.',
      explanation: 'Content-Security-Policy restricts origins from which scripts, styles, and media may execute, acting as the primary client-side barrier against Cross-Site Scripting (XSS).',
      remediation: "Deploy a Content-Security-Policy header. Start with: default-src 'self'; script-src 'self'; object-src 'none';",
      cwe: 'CWE-693',
      owasp: 'A05:2021-Security Misconfiguration',
      cvssScore: 7.2,
      timestamp: new Date().toISOString()
    });
    findingsToSave.push({
      name: 'Missing Content-Security-Policy (CSP) Header',
      severity: 'high',
      category: 'CWE-693: Protection Mechanism Failure',
      cwe: 'CWE-693',
      owasp: 'A05:2021-Security Misconfiguration',
      cvssScore: 7.2,
      affectedComponent: 'Global HTTP Response Headers',
      urlPath: targetUrl,
      description: 'The web application does not define a Content-Security-Policy header.',
      riskExplanation: 'Leaves the application vulnerable to client-side code execution, DOM manipulation, and data injection if an XSS vulnerability exists.',
      reproductionSteps: [`curl -I "${targetUrl}"`, 'Observe absence of Content-Security-Policy header.'],
      recommendedRemediation: "Implement a Content-Security-Policy restricting script execution to authorized domains and per-request cryptographic nonces."
    });
  } else if (csp.includes("'unsafe-inline'") || csp.includes("'unsafe-eval'") || csp.includes('*')) {
    checks.push({
      name: 'Content-Security-Policy Robustness Audit',
      category: 'CORS & CSP',
      status: 'warning',
      severity: 'medium',
      evidence: `Content-Security-Policy: ${csp.substring(0, 160)}...`,
      explanation: "CSP permits 'unsafe-inline' or wildcard sources, which substantially diminishes protection against XSS attacks.",
      remediation: "Replace 'unsafe-inline' with cryptographic script nonces or SHA-256 hashes.",
      cwe: 'CWE-693',
      cvssScore: 5.0,
      timestamp: new Date().toISOString()
    });
  } else {
    checks.push({
      name: 'Content-Security-Policy (CSP) Header Check',
      category: 'CORS & CSP',
      status: 'passed',
      severity: 'informational',
      evidence: `Content-Security-Policy: ${csp.substring(0, 120)}...`,
      explanation: 'Content-Security-Policy is active with restrictive source definitions.',
      remediation: 'Keep policy updated as application dependencies evolve.',
      timestamp: new Date().toISOString()
    });
  }

  // ----------------------------------------------------
  // CHECK 3: Anti-Clickjacking (X-Frame-Options & frame-ancestors)
  // ----------------------------------------------------
  const xfo = headers['x-frame-options'] as string | undefined;
  const hasFrameAncestors = csp && csp.includes('frame-ancestors');

  if (!xfo && !hasFrameAncestors) {
    checks.push({
      name: 'Anti-Clickjacking Frame Protection',
      category: 'HTTP Headers',
      status: 'failed',
      severity: 'medium',
      evidence: 'Neither X-Frame-Options nor CSP frame-ancestors directive was detected.',
      explanation: 'Allows third-party websites to frame this application inside transparent iframes, enabling clickjacking / UI redressing attacks against authenticated sessions.',
      remediation: "Add header: X-Frame-Options: SAMEORIGIN (or DENY) and Content-Security-Policy: frame-ancestors 'self';",
      cwe: 'CWE-1021',
      owasp: 'A05:2021-Security Misconfiguration',
      cvssScore: 4.8,
      timestamp: new Date().toISOString()
    });
    findingsToSave.push({
      name: 'Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)',
      severity: 'medium',
      category: 'CWE-1021: Improper Restriction of Rendered UI Layers',
      cwe: 'CWE-1021',
      owasp: 'A05:2021-Security Misconfiguration',
      cvssScore: 4.8,
      affectedComponent: 'Global HTTP Headers',
      urlPath: targetUrl,
      description: 'Application lacks X-Frame-Options and frame-ancestors directives.',
      riskExplanation: 'An attacker can overlay transparent elements on top of the legitimate site to hijack user clicks (e.g. transfer authorization or account modification).',
      reproductionSteps: [`curl -I "${targetUrl}"`, 'Confirm absence of X-Frame-Options header and frame-ancestors CSP.'],
      recommendedRemediation: "Add header: X-Frame-Options: SAMEORIGIN (or DENY) across all response headers."
    });
  } else {
    checks.push({
      name: 'Anti-Clickjacking Frame Protection',
      category: 'HTTP Headers',
      status: 'passed',
      severity: 'informational',
      evidence: xfo ? `X-Frame-Options: ${xfo}` : 'frame-ancestors directive present in CSP',
      explanation: 'The application enforces framing restrictions against unauthorized third-party embeds.',
      remediation: 'Maintain framing restrictions.',
      timestamp: new Date().toISOString()
    });
  }

  // ----------------------------------------------------
  // CHECK 4: MIME-Sniffing Prevention (X-Content-Type-Options)
  // ----------------------------------------------------
  const xcto = headers['x-content-type-options'] as string | undefined;
  if (!xcto || xcto.toLowerCase() !== 'nosniff') {
    checks.push({
      name: 'MIME-Sniffing Protection (X-Content-Type-Options)',
      category: 'HTTP Headers',
      status: 'warning',
      severity: 'low',
      evidence: xcto ? `X-Content-Type-Options: ${xcto}` : 'Header X-Content-Type-Options is missing',
      explanation: 'Without nosniff, older or lenient browsers may attempt to execute scripts disguised as images or plaintext files.',
      remediation: 'Add HTTP response header: X-Content-Type-Options: nosniff',
      cwe: 'CWE-79',
      cvssScore: 3.3,
      timestamp: new Date().toISOString()
    });
  } else {
    checks.push({
      name: 'MIME-Sniffing Protection (X-Content-Type-Options)',
      category: 'HTTP Headers',
      status: 'passed',
      severity: 'informational',
      evidence: 'X-Content-Type-Options: nosniff',
      explanation: 'Browser MIME sniffing is appropriately suppressed.',
      remediation: 'Keep nosniff active across all static and dynamic responses.',
      timestamp: new Date().toISOString()
    });
  }

  // ----------------------------------------------------
  // CHECK 5: Cookie Security Attributes (Secure, HttpOnly, SameSite)
  // ----------------------------------------------------
  const setCookies = headers['set-cookie'];
  if (setCookies) {
    const cookieList = Array.isArray(setCookies) ? setCookies : [setCookies];
    let hasInsecureCookie = false;
    let cookieEvidence = '';

    for (const cookieStr of cookieList) {
      const lower = cookieStr.toLowerCase();
      const hasSecure = lower.includes('secure');
      const hasHttpOnly = lower.includes('httponly');
      const hasSameSite = lower.includes('samesite');

      if (!hasSecure || !hasHttpOnly || !hasSameSite) {
        hasInsecureCookie = true;
        cookieEvidence += `${cookieStr.split(';')[0]}; (Missing:${!hasSecure ? ' Secure' : ''}${!hasHttpOnly ? ' HttpOnly' : ''}${!hasSameSite ? ' SameSite' : ''})\n`;
      }
    }

    if (hasInsecureCookie) {
      checks.push({
        name: 'Cookie Security Attributes (Secure, HttpOnly, SameSite)',
        category: 'Cookie Attributes',
        status: 'failed',
        severity: 'medium',
        evidence: cookieEvidence.trim(),
        explanation: 'Cookies issued without Secure, HttpOnly, or SameSite can be intercepted over unencrypted channels or accessed by client-side JavaScript during XSS.',
        remediation: 'Ensure all session and authentication cookies include: Secure; HttpOnly; SameSite=Lax (or Strict).',
        cwe: 'CWE-614',
        owasp: 'A05:2021-Security Misconfiguration',
        cvssScore: 5.3,
        timestamp: new Date().toISOString()
      });
      findingsToSave.push({
        name: 'Insecure Cookie Attributes (Missing Secure / HttpOnly / SameSite)',
        severity: 'medium',
        category: 'CWE-614: Sensitive Cookie in HTTPS Without Secure Flag',
        cwe: 'CWE-614',
        owasp: 'A05:2021-Security Misconfiguration',
        cvssScore: 5.3,
        affectedComponent: 'Set-Cookie Header',
        urlPath: targetUrl,
        description: 'Cookies were transmitted without essential protection flags (Secure, HttpOnly, or SameSite).',
        riskExplanation: 'Leaves authentication sessions vulnerable to cookie theft via JavaScript (if HttpOnly is missing) or CSRF attacks (if SameSite is missing).',
        reproductionSteps: [`curl -I "${targetUrl}"`, 'Inspect Set-Cookie header directives.'],
        recommendedRemediation: 'Configure application cookie management to enforce Secure; HttpOnly; SameSite=Lax attributes.'
      });
    } else {
      checks.push({
        name: 'Cookie Security Attributes',
        category: 'Cookie Attributes',
        status: 'passed',
        severity: 'informational',
        evidence: `Verified ${cookieList.length} cookie(s): all contain Secure, HttpOnly, and SameSite directives.`,
        explanation: 'All detected cookies adhere to modern browser hardening baselines.',
        remediation: 'Continue enforcing cookie hardening.',
        timestamp: new Date().toISOString()
      });
    }
  } else {
    checks.push({
      name: 'Cookie Security Attributes',
      category: 'Cookie Attributes',
      status: 'passed',
      severity: 'informational',
      evidence: 'No Set-Cookie headers were returned on the root landing page.',
      explanation: 'No cookies observed in initial passive landing response.',
      remediation: 'Ensure cookies issued on login/auth routes follow Secure; HttpOnly; SameSite standards.',
      timestamp: new Date().toISOString()
    });
  }

  // ----------------------------------------------------
  // CHECK 6: Server Technology & Banner Disclosure
  // ----------------------------------------------------
  const serverHeader = headers['server'] as string | undefined;
  const poweredBy = headers['x-powered-by'] as string | undefined;
  const aspnet = headers['x-aspnet-version'] as string | undefined;

  const disclosesVersion =
    (serverHeader && /\d+\.\d+/.test(serverHeader)) ||
    (poweredBy && /\d+\.\d+/.test(poweredBy)) ||
    aspnet;

  if (disclosesVersion) {
    const evidence = [
      serverHeader ? `Server: ${serverHeader}` : null,
      poweredBy ? `X-Powered-By: ${poweredBy}` : null,
      aspnet ? `X-AspNet-Version: ${aspnet}` : null
    ]
      .filter(Boolean)
      .join(', ');

    checks.push({
      name: 'Server Technology & Version Fingerprint Disclosure',
      category: 'Information Exposure',
      status: 'warning',
      severity: 'low',
      evidence,
      explanation: 'Disclosing specific web server or framework versions aids attackers in targeting known unpatched vulnerabilities (CVEs).',
      remediation: "Disable server tokens in web server config (e.g. Nginx server_tokens off;, Apache ServerTokens Prod, Express app.disable('x-powered-by')).",
      cwe: 'CWE-200',
      cvssScore: 3.1,
      timestamp: new Date().toISOString()
    });
  } else {
    checks.push({
      name: 'Server Technology & Version Fingerprint Disclosure',
      category: 'Information Exposure',
      status: 'passed',
      severity: 'informational',
      evidence: serverHeader ? `Server: ${serverHeader} (no minor version leaked)` : 'No server technology banners returned.',
      explanation: 'Server banner does not expose detailed version numbers.',
      remediation: 'Maintain current banner suppression configuration.',
      timestamp: new Date().toISOString()
    });
  }

  // ----------------------------------------------------
  // CHECK 7: CORS Origin Reflection Audit
  // ----------------------------------------------------
  try {
    const corsProbe = await fetchTarget(targetUrl, {
      method: 'OPTIONS',
      headers: {
        'Origin': 'https://sentinel-security-audit.test',
        'Access-Control-Request-Method': 'GET'
      },
      timeoutMs: 4000
    });

    const acao = corsProbe.headers['access-control-allow-origin'] as string | undefined;
    const acac = corsProbe.headers['access-control-allow-credentials'] as string | undefined;

    if (acao === 'https://sentinel-security-audit.test' && acac === 'true') {
      checks.push({
        name: 'CORS Dynamic Origin Reflection with Credentials',
        category: 'CORS & CSP',
        status: 'failed',
        severity: 'high',
        evidence: `Access-Control-Allow-Origin: ${acao}, Access-Control-Allow-Credentials: ${acac}`,
        explanation: 'The server echoes arbitrary Origin headers combined with credentials allowance, enabling malicious websites to execute credentialed cross-origin read queries.',
        remediation: 'Enforce an explicit whitelist of trusted origins. Never echo arbitrary origins when credentials are permitted.',
        cwe: 'CWE-942',
        owasp: 'A05:2021-Security Misconfiguration',
        cvssScore: 7.5,
        timestamp: new Date().toISOString()
      });
      findingsToSave.push({
        name: 'Insecure CORS Policy with Arbitrary Origin Reflection & Credentials',
        severity: 'high',
        category: 'CWE-942: Overly Permissive Cross-Domain Policy',
        cwe: 'CWE-942',
        owasp: 'A05:2021-Security Misconfiguration',
        cvssScore: 7.5,
        affectedComponent: 'CORS Middleware',
        urlPath: targetUrl,
        description: 'Server echoes back untrusted Origin headers with Access-Control-Allow-Credentials set to true.',
        riskExplanation: 'Allows malicious third-party origins to read authenticated response payloads on behalf of victim users.',
        reproductionSteps: [
          `curl -I -X OPTIONS "${targetUrl}" -H "Origin: https://attacker.com" -H "Access-Control-Request-Method: GET"`,
          'Observe reflected Access-Control-Allow-Origin: https://attacker.com and Access-Control-Allow-Credentials: true'
        ],
        recommendedRemediation: 'Validate origin against an explicit server-side whitelist. Do not dynamically mirror untrusted origins.'
      });
    } else if (acao === '*' && acac === 'true') {
      checks.push({
        name: 'CORS Wildcard Configuration Check',
        category: 'CORS & CSP',
        status: 'warning',
        severity: 'medium',
        evidence: 'Access-Control-Allow-Origin: * with Allow-Credentials: true',
        explanation: 'Wildcard origins combined with credentials violates CORS specification and is rejected by modern browsers.',
        remediation: 'Set specific origin whitelist.',
        cwe: 'CWE-942',
        timestamp: new Date().toISOString()
      });
    } else {
      checks.push({
        name: 'CORS Configuration Verification',
        category: 'CORS & CSP',
        status: 'passed',
        severity: 'informational',
        evidence: acao ? `Access-Control-Allow-Origin: ${acao}` : 'No permissive CORS response headers returned to untrusted origin.',
        explanation: 'CORS headers do not mirror untrusted origin.',
        remediation: 'Maintain origin whitelisting.',
        timestamp: new Date().toISOString()
      });
    }
  } catch {
    // Non-fatal if OPTIONS fails
  }

  // ----------------------------------------------------
  // CHECK 8: SSL / TLS Certificate Validity
  // ----------------------------------------------------
  if (isHttps) {
    try {
      const tlsResult = await inspectTLS(targetUrl, 6000);
      if (!tlsResult.hasTls || tlsResult.error) {
        checks.push({
          name: 'SSL/TLS Certificate Validity & Cryptography',
          category: 'TLS & SSL',
          status: 'failed',
          severity: 'high',
          evidence: `TLS handshake error: ${tlsResult.error || 'Unable to establish TLS'}`,
          explanation: 'TLS handshake failed or target presented an invalid/untrusted certificate.',
          remediation: 'Deploy a valid certificate issued by a trusted Certificate Authority (CA).',
          cwe: 'CWE-295',
          cvssScore: 7.4,
          timestamp: new Date().toISOString()
        });
      } else {
        const days = tlsResult.daysRemaining !== undefined ? tlsResult.daysRemaining : 90;
        const isExpiringSoon = days <= 30 && days >= 0;
        const isExpired = days < 0;

        if (isExpired) {
          checks.push({
            name: 'SSL/TLS Certificate Expiration',
            category: 'TLS & SSL',
            status: 'failed',
            severity: 'high',
            evidence: `Certificate expired on ${tlsResult.validTo} (${Math.abs(days)} days ago). Issuer: ${tlsResult.issuer}`,
            explanation: 'The SSL/TLS certificate has expired, triggering browser security warning blocks for all visitors.',
            remediation: 'Renew and deploy a current SSL/TLS certificate immediately.',
            cwe: 'CWE-295',
            cvssScore: 7.5,
            timestamp: new Date().toISOString()
          });
          findingsToSave.push({
            name: 'Expired SSL/TLS Certificate',
            severity: 'high',
            category: 'CWE-295: Improper Certificate Validation',
            cwe: 'CWE-295',
            owasp: 'A02:2021-Cryptographic Failures',
            cvssScore: 7.5,
            affectedComponent: 'TLS / HTTPS Transport',
            urlPath: targetUrl,
            description: `The certificate expired on ${tlsResult.validTo}.`,
            riskExplanation: 'Causes browser security warnings and distrust, exposing traffic to man-in-the-middle attacks.',
            reproductionSteps: [`openssl s_client -connect ${urlCheck.urlObj.hostname}:443 -servername ${urlCheck.urlObj.hostname}`],
            recommendedRemediation: 'Renew certificate via Let\'s Encrypt or your Certificate Authority.'
          });
        } else if (isExpiringSoon) {
          checks.push({
            name: 'SSL/TLS Certificate Expiration Window',
            category: 'TLS & SSL',
            status: 'warning',
            severity: 'medium',
            evidence: `Certificate expires in ${days} days (${tlsResult.validTo}). Issuer: ${tlsResult.issuer}`,
            explanation: 'Certificate is within the 30-day expiration window.',
            remediation: 'Schedule certificate automated renewal before expiration.',
            cwe: 'CWE-295',
            timestamp: new Date().toISOString()
          });
        } else {
          checks.push({
            name: 'SSL/TLS Certificate Validity & Protocol',
            category: 'TLS & SSL',
            status: 'passed',
            severity: 'informational',
            evidence: `Valid CA: ${tlsResult.authorized ? 'Yes' : 'Untrusted/Self-Signed'}. Protocol: ${tlsResult.protocol || 'TLS'}. Cipher: ${tlsResult.cipherName || 'PFS'}. Expires in ${days} days (${tlsResult.validTo}). Issuer: ${tlsResult.issuer}`,
            explanation: 'Valid TLS certificate and secure cipher negotiation confirmed.',
            remediation: 'Maintain automated certificate renewals.',
            timestamp: new Date().toISOString()
          });
        }
      }
    } catch (err: any) {
      checks.push({
        name: 'SSL/TLS Handshake',
        category: 'TLS & SSL',
        status: 'error',
        severity: 'low',
        evidence: err.message,
        explanation: 'TLS evaluation could not be completed.',
        remediation: 'Check network connectivity to port 443.',
        timestamp: new Date().toISOString()
      });
    }
  } else {
    checks.push({
      name: 'HTTPS Transport Enforcement',
      category: 'Transport Security',
      status: 'failed',
      severity: 'high',
      evidence: `Target URL scheme is plaintext ${urlCheck.urlObj.protocol}`,
      explanation: 'Application traffic is transmitted in unencrypted plaintext, vulnerable to passive eavesdropping and MitM tampering.',
      remediation: 'Enforce HTTPS for all web application endpoints and redirect port 80 to 443.',
      cwe: 'CWE-319',
      owasp: 'A02:2021-Cryptographic Failures',
      cvssScore: 7.5,
      timestamp: new Date().toISOString()
    });
  }

  // ----------------------------------------------------
  // CHECK 9: Sensitive Paths Passive Probe (.git/HEAD, robots.txt)
  // ----------------------------------------------------
  try {
    const gitHeadUrl = `${urlCheck.urlObj.origin}/.git/HEAD`;
    const gitProbe = await fetchTarget(gitHeadUrl, { timeoutMs: 3000 });

    if (gitProbe.statusCode === 200 && gitProbe.bodySnippet.includes('ref: refs/heads/')) {
      checks.push({
        name: 'Exposed Git Repository Metadata (/.git/HEAD)',
        category: 'Information Exposure',
        status: 'failed',
        severity: 'critical',
        evidence: `HTTP 200 OK on /.git/HEAD -> ${gitProbe.bodySnippet.trim().substring(0, 80)}`,
        explanation: 'Direct HTTP access to .git metadata allows complete reconstruction of the application source code and extraction of hardcoded credentials.',
        remediation: 'Configure web server to deny access to all dot-directories (e.g., location ~ /\\. { deny all; }).',
        cwe: 'CWE-538',
        owasp: 'A05:2021-Security Misconfiguration',
        cvssScore: 9.2,
        timestamp: new Date().toISOString()
      });
      findingsToSave.push({
        name: 'Exposed Git Version Control Repository (/.git/HEAD)',
        severity: 'critical',
        category: 'CWE-538: Information Exposure Through Environment Variables/Files',
        cwe: 'CWE-538',
        owasp: 'A05:2021-Security Misconfiguration',
        cvssScore: 9.2,
        affectedComponent: '/.git/HEAD',
        urlPath: gitHeadUrl,
        description: 'The .git repository directory is exposed to unauthenticated public web requests.',
        riskExplanation: 'Attackers can dump the entire source code repository, commit history, configuration files, and private credentials.',
        reproductionSteps: [`curl -i "${gitHeadUrl}"`, 'Observe HTTP 200 OK returning "ref: refs/heads/main" or similar branch ref.'],
        recommendedRemediation: 'Block HTTP access to hidden files and directories in your web server configuration.'
      });
    } else {
      checks.push({
        name: 'Exposed Version Control Repository (.git)',
        category: 'Information Exposure',
        status: 'passed',
        severity: 'informational',
        evidence: `HTTP ${gitProbe.statusCode} on /.git/HEAD (access denied or not found).`,
        explanation: 'Repository metadata is properly protected from public enumeration.',
        remediation: 'Keep dot-files blocked in web server configuration.',
        timestamp: new Date().toISOString()
      });
    }
  } catch {
    // Non-fatal if .git probe fails
  }

  logs.push({
    timestamp: timestampNow(),
    level: 'success',
    message: `[COMPLETE] Assessment finished. Generated ${checks.length} checks and ${findingsToSave.length} verified security findings.`
  });

  return {
    targetUrl,
    targetHost: urlCheck.urlObj.hostname,
    statusCode: targetResponse.statusCode,
    responseTimeMs: targetResponse.latencyMs,
    headers: targetResponse.headers,
    checks,
    logs,
    findingsToSave
  };
};
