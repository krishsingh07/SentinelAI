import { Target, Vulnerability, Scan, Evidence, SecurityReport, AppSettings } from '../types';

export const INITIAL_TARGETS: Target[] = [
  {
    id: 'tgt-local-lab',
    name: 'World Monitor Local Lab',
    url: 'http://127.0.0.1:5173/',
    environment: 'development',
    description: 'Owner-authorized local monitoring web application for passive academic evaluation.',
    authorizationStatus: 'authorized',
    authorizedBy: 'Local Lab Administrator (Owner Approval)',
    authorizationDate: '2026-11-24',
    lastScanDate: null,
    createdAt: '2026-11-24',
    riskScore: 100,
    tags: ['local-lab', 'owner-authorized', 'monitoring-app'],
    isDemo: false
  },
  {
    id: 'tgt-01',
    name: 'Apex Financial Portal',
    url: 'https://portal.apex-finance.demo',
    environment: 'production',
    description: 'Core customer banking and retail account management web portal.',
    authorizationStatus: 'authorized',
    authorizedBy: 'Marcus Vance (CISO Office)',
    authorizationDate: '2026-09-15',
    lastScanDate: '2026-10-28 14:22',
    createdAt: '2026-08-01',
    riskScore: 72,
    tags: ['FinTech', 'PCI-DSS', 'Core-Web']
  },
  {
    id: 'tgt-02',
    name: 'Nexus Cloud API Gateway',
    url: 'https://api.nexuscloud-demo.io',
    environment: 'staging',
    description: 'REST & GraphQL microservices gateway routing internal business transactions.',
    authorizationStatus: 'authorized',
    authorizedBy: 'Elena Rostova (DevSecOps Lead)',
    authorizationDate: '2026-10-01',
    lastScanDate: '2026-10-29 09:15',
    createdAt: '2026-09-10',
    riskScore: 84,
    tags: ['API', 'OAuth2', 'Cloud']
  },
  {
    id: 'tgt-03',
    name: 'HealthTrack Patient Portal',
    url: 'https://patients.healthtrack-app.demo',
    environment: 'production',
    description: 'HIPAA-regulated electronic health records and telehealth consultation interface.',
    authorizationStatus: 'authorized',
    authorizedBy: 'Dr. Sarah Lin (Chief Compliance Officer)',
    authorizationDate: '2026-08-20',
    lastScanDate: '2026-10-27 18:40',
    createdAt: '2026-07-15',
    riskScore: 54,
    tags: ['HIPAA', 'ePHI', 'Healthcare']
  },
  {
    id: 'tgt-04',
    name: 'OmniPay Merchant Checkout',
    url: 'https://checkout.omnimerchant.demo',
    environment: 'production',
    description: 'Payment transaction processing widget and merchant settlement dashboard.',
    authorizationStatus: 'authorized',
    authorizedBy: 'Alex Thorne (VP Security)',
    authorizationDate: '2026-10-10',
    lastScanDate: '2026-10-30 11:05',
    createdAt: '2026-09-25',
    riskScore: 42,
    tags: ['Payment', 'Stripe-Partner', 'Critical-Path']
  },
  {
    id: 'tgt-05',
    name: 'E-Shop Microservices Staging',
    url: 'https://staging.eshop-internal.demo',
    environment: 'staging',
    description: 'NextGen headless storefront testbed with Redis caching and elasticsearch backend.',
    authorizationStatus: 'pending',
    authorizedBy: 'Pending Security Review',
    authorizationDate: '2026-10-25',
    lastScanDate: null,
    createdAt: '2026-10-20',
    riskScore: 90,
    tags: ['E-Commerce', 'NodeJS', 'Candidate']
  }
];

export const INITIAL_VULNERABILITIES: Vulnerability[] = [
  {
    id: 'vuln-01',
    scanId: 'scn-01',
    targetId: 'tgt-04',
    targetName: 'OmniPay Merchant Checkout',
    name: 'SQL Injection in Order Tracking ID Parameter',
    severity: 'critical',
    category: 'CWE-89: SQL Injection',
    status: 'open',
    discoveryDate: '2026-10-30',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'validated',
    affectedComponent: '/api/v1/orders/track',
    urlPath: 'https://checkout.omnimerchant.demo/api/v1/orders/track?orderId=',
    parameter: 'orderId',
    description: 'The order tracking query is vulnerable to boolean-based and time-based blind SQL injection when parsing the orderId GET parameter without parameterized query binding.',
    riskExplanation: 'An unauthenticated attacker can dump backend database records, bypass authentication, read customer credit card tokens, and potentially escalate privileges on the database server.',
    reproductionSteps: [
      "Send GET request to '/api/v1/orders/track?orderId=ORD-99123' AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)-- -",
      "Verify response latency increases from 45ms to 5040ms.",
      "Inject payload: ' UNION SELECT null, username, password_hash, email FROM admin_users--",
      "Observe database returns hashed administrator credentials in payload response."
    ],
    recommendedRemediation: 'Employ Prepared Statements (Parameterized Queries) with ORM mapping or explicit bind variables. Avoid dynamic SQL string concatenation. Ensure the database user has least-privilege permissions.',
    cvssScore: 9.8,
    cwe: 'CWE-89',
    evidenceCount: 2
  },
  {
    id: 'vuln-02',
    scanId: 'scn-02',
    targetId: 'tgt-04',
    targetName: 'OmniPay Merchant Checkout',
    name: 'Exposed .git/ Directory and Version Control Metadata',
    severity: 'critical',
    category: 'CWE-538: Information Exposure Through Environment Variables/Files',
    status: 'confirmed',
    discoveryDate: '2026-10-29',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'validated',
    affectedComponent: '/.git/config',
    urlPath: 'https://checkout.omnimerchant.demo/.git/config',
    description: 'Web server configuration permits direct HTTP GET access to the repository .git/ folder, exposing internal commit history, configuration secrets, and developer branch details.',
    riskExplanation: 'Attackers can reconstruct the complete source code repository, extract hardcoded database credentials, API private keys, and discover zero-day vulnerabilities in the business logic.',
    reproductionSteps: [
      "Execute curl -i 'https://checkout.omnimerchant.demo/.git/config'",
      "Observe HTTP 200 OK containing [core] repositoryformatversion = 0 and remote url references.",
      "Verify git-dumper or similar automated extraction tool can reconstruct source files."
    ],
    recommendedRemediation: 'Configure Nginx / Apache to explicitly deny access to all hidden dot-directories and dot-files (e.g. location ~ /\\. { deny all; }). Remove repository artifacts from webroot during CI/CD build deployment.',
    cvssScore: 9.1,
    cwe: 'CWE-538',
    evidenceCount: 1
  },
  {
    id: 'vuln-03',
    scanId: 'scn-03',
    targetId: 'tgt-03',
    targetName: 'HealthTrack Patient Portal',
    name: 'Reflected Cross-Site Scripting (XSS) in Medical Provider Filter',
    severity: 'high',
    category: 'CWE-79: Cross-Site Scripting (XSS)',
    status: 'open',
    discoveryDate: '2026-10-27',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'validated',
    affectedComponent: '/portal/doctors/search',
    urlPath: 'https://patients.healthtrack-app.demo/portal/doctors/search?specialty=',
    parameter: 'specialty',
    description: 'The search filter reflects user input into an HTML element without context-aware escaping or sanitization, allowing execution of malicious JavaScript within the patient session.',
    riskExplanation: 'Session hijacking, medical record data theft, keylogging of patient inputs, and unauthorized actions executed on behalf of authenticated healthcare practitioners.',
    reproductionSteps: [
      "Navigate to 'https://patients.healthtrack-app.demo/portal/doctors/search?specialty=%22%3E%3Cscript%3Ealert(document.domain)%3C/script%3E'",
      "Inspect rendered DOM: injected script tag executes alert dialog without being sanitized.",
      "Verify execution of modern payload bypassing basic naive filters: <img src=x onerror=console.log(document.cookie)>"
    ],
    recommendedRemediation: 'Implement context-aware HTML entity encoding on all user-supplied reflections using DOMPurify or framework built-in escaping. Deploy a strict Content-Security-Policy (CSP) disallowing unsafe-inline scripts.',
    cvssScore: 8.2,
    cwe: 'CWE-79',
    evidenceCount: 1
  },
  {
    id: 'vuln-04',
    scanId: 'scn-04',
    targetId: 'tgt-02',
    targetName: 'Nexus Cloud API Gateway',
    name: 'CORS Misconfiguration with Arbitrary Origin Reflection',
    severity: 'high',
    category: 'CWE-942: Overly Permissive Cross-Domain Policy',
    status: 'confirmed',
    discoveryDate: '2026-10-29',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'pending_validation',
    affectedComponent: '/api/v2/users/me',
    urlPath: 'https://api.nexuscloud-demo.io/api/v2/users/me',
    description: 'The API server trusts arbitrary Origin headers sent in cross-origin preflight and GET requests, reflecting back the origin alongside Access-Control-Allow-Credentials: true.',
    riskExplanation: 'Malicious websites visited by an authenticated developer or user can perform credentialed cross-origin read requests, exfiltrating private API keys, cloud tokens, and tenant IDs.',
    reproductionSteps: [
      "Send request with header 'Origin: https://attacker-controlled.site'",
      "Observe response headers containing 'Access-Control-Allow-Origin: https://attacker-controlled.site' and 'Access-Control-Allow-Credentials: true'.",
      "Run fetch() from foreign domain with credentials='include'; verify successful JSON response extraction."
    ],
    recommendedRemediation: 'Enforce an explicit whitelist of approved origins instead of dynamically echoing the Origin header. Never combine wildcard (*) or reflected origins with Access-Control-Allow-Credentials: true.',
    cvssScore: 7.5,
    cwe: 'CWE-942',
    evidenceCount: 1
  },
  {
    id: 'vuln-05',
    scanId: 'scn-01',
    targetId: 'tgt-01',
    targetName: 'Apex Financial Portal',
    name: 'Missing Strict-Transport-Security (HSTS) Header',
    severity: 'medium',
    category: 'CWE-319: Cleartext Transmission of Sensitive Information',
    status: 'confirmed',
    discoveryDate: '2026-10-28',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'validated',
    affectedComponent: 'Global HTTP Response Headers',
    urlPath: 'https://portal.apex-finance.demo/',
    description: 'The web application serves traffic over HTTPS but fails to include the HTTP Strict-Transport-Security header to mandate encrypted connections and prevent SSL stripping.',
    riskExplanation: 'Man-in-the-Middle (MitM) attackers on local network segments or rogue Wi-Fi can downgrade HTTPS connections to HTTP and intercept sensitive session tokens and banking credentials.',
    reproductionSteps: [
      "Issue curl -I https://portal.apex-finance.demo/",
      "Review headers: verify 'Strict-Transport-Security' header is absent.",
      "Attempt plaintext HTTP request on port 80; observe 302 redirect without HSTS instruction."
    ],
    recommendedRemediation: 'Add HTTP response header: Strict-Transport-Security: max-age=63072000; includeSubDomains; preload across all edge reverse proxies and CDNs.',
    cvssScore: 5.4,
    cwe: 'CWE-319',
    evidenceCount: 1
  },
  {
    id: 'vuln-06',
    scanId: 'scn-01',
    targetId: 'tgt-04',
    targetName: 'OmniPay Merchant Checkout',
    name: 'Session Cookie Missing SameSite and Secure Flags',
    severity: 'medium',
    category: 'CWE-614: Sensitive Cookie in HTTPS Without Secure Flag',
    status: 'open',
    discoveryDate: '2026-10-30',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'validated',
    affectedComponent: 'Set-Cookie: session_token',
    urlPath: 'https://checkout.omnimerchant.demo/login',
    description: 'The authentication session cookie is issued without the Secure directive and with SameSite=None, leaving it susceptible to transmission over unencrypted channels and CSRF attacks.',
    riskExplanation: 'Unintended cross-site request forgery and cookie leakage during plaintext redirects, potentially leading to unauthorized transactions on behalf of merchants.',
    reproductionSteps: [
      "Submit valid credentials to '/api/v1/auth/login'.",
      "Inspect Set-Cookie response header: 'Set-Cookie: session_token=xyz9981; Path=/; HttpOnly'.",
      "Notice missing 'Secure' and 'SameSite=Lax/Strict' attributes."
    ],
    recommendedRemediation: 'Update cookie configuration to enforce: Set-Cookie: session_token=...; Path=/; Secure; HttpOnly; SameSite=Lax. For modern applications, prefix session cookies with __Host-.',
    cvssScore: 5.3,
    cwe: 'CWE-614',
    evidenceCount: 1
  },
  {
    id: 'vuln-07',
    scanId: 'scn-03',
    targetId: 'tgt-02',
    targetName: 'Nexus Cloud API Gateway',
    name: 'GraphQL Introspection Query Enabled in Production',
    severity: 'medium',
    category: 'CWE-200: Information Exposure',
    status: 'open',
    discoveryDate: '2026-10-29',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'validated',
    affectedComponent: '/graphql',
    urlPath: 'https://api.nexuscloud-demo.io/graphql',
    description: 'The production GraphQL endpoint permits full __schema introspection queries, exposing all types, fields, queries, mutations, and deprecated internal methods to anonymous callers.',
    riskExplanation: 'Detailed blueprint of the entire data schema accelerates targeted attack planning against undocumented admin mutations and unshielded relationships.',
    reproductionSteps: [
      "Send POST request to '/graphql' with body {\"query\": \"{ __schema { types { name } } }\"}",
      "Observe full JSON schema graph returned without authentication."
    ],
    recommendedRemediation: 'Disable GraphQL introspection in production environments (e.g. Apollo Server introspection: false). Restrict query complexity and depth.',
    cvssScore: 5.0,
    cwe: 'CWE-200',
    evidenceCount: 1
  },
  {
    id: 'vuln-08',
    scanId: 'scn-01',
    targetId: 'tgt-01',
    targetName: 'Apex Financial Portal',
    name: 'Clickjacking Protection Missing (X-Frame-Options & CSP)',
    severity: 'low',
    category: 'CWE-1021: Improper Restriction of Rendered UI Layers',
    status: 'open',
    discoveryDate: '2026-10-28',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'validated',
    affectedComponent: 'Global Headers',
    urlPath: 'https://portal.apex-finance.demo/',
    description: 'The application does not provide an X-Frame-Options header or a Content-Security-Policy frame-ancestors directive, allowing the page to be rendered within an iframe on third-party domains.',
    riskExplanation: 'An attacker can frame the application inside a transparent overlay and trick authenticated banking users into clicking malicious or transfer-triggering actions.',
    reproductionSteps: [
      "Create local HTML file with <iframe src='https://portal.apex-finance.demo/'></iframe>.",
      "Open in browser; page renders successfully without browser security blocking."
    ],
    recommendedRemediation: 'Add Content-Security-Policy: frame-ancestors \'self\'; and X-Frame-Options: SAMEORIGIN to all response headers.',
    cvssScore: 3.8,
    cwe: 'CWE-1021',
    evidenceCount: 0
  },
  {
    id: 'vuln-09',
    scanId: 'scn-02',
    targetId: 'tgt-01',
    targetName: 'Apex Financial Portal',
    name: 'IDOR in Legacy Statement Download Endpoint',
    severity: 'critical',
    category: 'CWE-639: Insecure Direct Object Reference (IDOR)',
    status: 'resolved',
    discoveryDate: '2026-09-18',
    reproducibilityStatus: 'not_reproducible',
    validationStatus: 'validated',
    affectedComponent: '/statements/download',
    urlPath: 'https://portal.apex-finance.demo/statements/download?statementId=89102',
    parameter: 'statementId',
    description: 'Statement download endpoint validated session existence but omitted tenant ownership check, allowing users to download arbitrary banking statements by incrementing integer ID.',
    riskExplanation: 'Mass unauthorized data breach of customer banking statements, transaction histories, and tax identifiers.',
    reproductionSteps: [
      "Log in as user A with statementId 89102.",
      "Change parameter to statementId=89103 (belonging to user B).",
      "Notice PDF statement was served without authorization barrier."
    ],
    recommendedRemediation: 'Bind object fetching to the session user identifier (e.g. SELECT * FROM statements WHERE id = ? AND user_id = ?). Use non-sequential UUIDs.',
    cvssScore: 9.3,
    cwe: 'CWE-639',
    evidenceCount: 1
  },
  {
    id: 'vuln-10',
    scanId: 'scn-01',
    targetId: 'tgt-02',
    targetName: 'Nexus Cloud API Gateway',
    name: 'Detailed Server Version and Framework Disclosure',
    severity: 'low',
    category: 'CWE-200: Information Exposure',
    status: 'confirmed',
    discoveryDate: '2026-10-29',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'validated',
    affectedComponent: 'Server & X-Powered-By Headers',
    urlPath: 'https://api.nexuscloud-demo.io/',
    description: 'HTTP response exposes "Server: nginx/1.18.0 (Ubuntu)" and "X-Powered-By: Express/4.17.1", revealing exact patch levels and operating system distribution.',
    riskExplanation: 'Facilitates targeted vulnerability research by attackers searching for known CVEs affecting specific minor revisions.',
    reproductionSteps: [
      "Issue curl -I https://api.nexuscloud-demo.io/health",
      "Inspect headers: Server and X-Powered-By disclose specific versions."
    ],
    recommendedRemediation: 'Configure server_tokens off; in Nginx configuration and app.disable(\'x-powered-by\') in Express application code.',
    cvssScore: 3.1,
    cwe: 'CWE-200',
    evidenceCount: 1
  },
  {
    id: 'vuln-11',
    scanId: 'scn-04',
    targetId: 'tgt-03',
    targetName: 'HealthTrack Patient Portal',
    name: 'Potential Blind LDAP Injection in Practitioner Directory',
    severity: 'medium',
    category: 'CWE-90: Improper Neutralization of Special Elements used in an LDAP Query',
    status: 'false_positive',
    discoveryDate: '2026-10-26',
    reproducibilityStatus: 'not_reproducible',
    validationStatus: 'rejected',
    affectedComponent: '/api/directory/staff',
    urlPath: 'https://patients.healthtrack-app.demo/api/directory/staff?ou=',
    parameter: 'ou',
    description: 'Automated heuristic flagged wildcards in parameter handling. Detailed manual retest confirmed input is passed to an in-memory mocked dictionary with strict regex filtering.',
    riskExplanation: 'Initially flagged as potential directory extraction; classified as false positive after source review.',
    reproductionSteps: [
      "Submit test payloads: '*(|(mail=*))'",
      "Observed 400 Bad Request with regex validation error.",
      "Verified sanitized query binding in backend repository."
    ],
    recommendedRemediation: 'Maintain strict regex whitelist on input parsing. No immediate code change required.',
    cvssScore: 4.5,
    cwe: 'CWE-90',
    evidenceCount: 1
  },
  {
    id: 'vuln-12',
    scanId: 'scn-01',
    targetId: 'tgt-01',
    targetName: 'Apex Financial Portal',
    name: 'Missing Permissions-Policy Security Header',
    severity: 'informational',
    category: 'CWE-693: Protection Mechanism Failure',
    status: 'open',
    discoveryDate: '2026-10-28',
    reproducibilityStatus: 'reproducible',
    validationStatus: 'pending_validation',
    affectedComponent: 'Global Headers',
    urlPath: 'https://portal.apex-finance.demo/',
    description: 'The application does not declare a Permissions-Policy (formerly Feature-Policy) header to explicitly restrict browser hardware APIs such as camera, microphone, and geolocation.',
    riskExplanation: 'In case of embedded third-party widgets or minor XSS, browser APIs could theoretically be probed without explicit site restrictions.',
    reproductionSteps: [
      "Check HTTP response headers for 'Permissions-Policy'. Header is missing."
    ],
    recommendedRemediation: 'Deploy header: Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()',
    cvssScore: 0.0,
    cwe: 'CWE-693',
    evidenceCount: 0
  }
];

export const INITIAL_SCANS: Scan[] = [
  {
    id: 'scn-01',
    targetId: 'tgt-04',
    targetName: 'OmniPay Merchant Checkout',
    targetUrl: 'https://checkout.omnimerchant.demo',
    scanType: 'owasp_top10_audit',
    status: 'completed',
    progress: 100,
    startTime: '2026-10-30 10:45:10',
    endTime: '2026-10-30 11:05:42',
    initiatedBy: 'Alex Thorne (VP Security)',
    findingsCount: {
      critical: 2,
      high: 0,
      medium: 1,
      low: 0,
      info: 0
    },
    checksRun: [
      { id: 'chk-01', name: 'HTTP Security Headers Baseline', category: 'HTTP Headers', status: 'failed', description: 'HSTS and CSP headers missing or misconfigured.', evidenceSnippet: 'Strict-Transport-Security: missing' },
      { id: 'chk-02', name: 'TLS / SSL Cipher Suite & Protocol Audit', category: 'TLS & SSL', status: 'passed', description: 'TLS 1.3 enforced with strong PFS cipher suites.' },
      { id: 'chk-03', name: 'Cookie Security & Flags Verification', category: 'Cookie Attributes', status: 'failed', description: 'Session cookies missing SameSite and Secure flags.', evidenceSnippet: 'Set-Cookie: session_token without Secure attribute' },
      { id: 'chk-04', name: 'Exposed Sensitive Files & Git Repositories', category: 'Information Exposure', status: 'failed', description: 'Direct access to /.git/config allowed.', evidenceSnippet: 'HTTP 200 OK on /.git/config' },
      { id: 'chk-05', name: 'SQL Injection Vulnerability Heuristics', category: 'Input Validation', status: 'failed', description: 'Time-delay based blind SQL injection detected on /api/v1/orders/track', evidenceSnippet: 'Response delayed by 5000ms upon SLEEP injection' },
      { id: 'chk-06', name: 'CORS & Cross-Domain Access Control', category: 'CORS & CSP', status: 'passed', description: 'Strict Origin validation in place for checkout endpoints.' }
    ],
    logs: [
      { id: 'log-01', timestamp: '10:45:10', level: 'info', message: 'Initializing passive assessment engine on target https://checkout.omnimerchant.demo' },
      { id: 'log-02', timestamp: '10:46:02', level: 'info', message: 'Target domain resolved: 198.51.100.42 (Cloudflare CDN)' },
      { id: 'log-03', timestamp: '10:48:15', level: 'warn', message: 'Security headers review: Missing Strict-Transport-Security & Content-Security-Policy' },
      { id: 'log-04', timestamp: '10:52:40', level: 'error', message: 'CRITICAL: /.git/config is accessible via unauthenticated GET request!' },
      { id: 'log-05', timestamp: '10:58:12', level: 'error', message: 'CRITICAL: Blind SQL injection pattern confirmed on /api/v1/orders/track?orderId=' },
      { id: 'log-06', timestamp: '11:05:42', level: 'success', message: 'Scan completed successfully. Generated 3 verified security findings.' }
    ]
  },
  {
    id: 'scn-02',
    targetId: 'tgt-01',
    targetName: 'Apex Financial Portal',
    targetUrl: 'https://portal.apex-finance.demo',
    scanType: 'full_passive',
    status: 'completed',
    progress: 100,
    startTime: '2026-10-28 14:00:20',
    endTime: '2026-10-28 14:22:15',
    initiatedBy: 'Marcus Vance (CISO Office)',
    findingsCount: {
      critical: 0,
      high: 0,
      medium: 1,
      low: 1,
      info: 1
    },
    checksRun: [
      { id: 'chk-11', name: 'HTTP Security Headers Baseline', category: 'HTTP Headers', status: 'warning', description: 'HSTS missing, Permissions-Policy missing.' },
      { id: 'chk-12', name: 'TLS 1.2 / 1.3 Configuration', category: 'TLS & SSL', status: 'passed', description: 'Valid CA certificate, TLS 1.3 active.' },
      { id: 'chk-13', name: 'Clickjacking Protection Review', category: 'CORS & CSP', status: 'failed', description: 'Missing X-Frame-Options and frame-ancestors CSP directive.' },
      { id: 'chk-14', name: 'Exposed Sensitive Endpoints', category: 'Information Exposure', status: 'passed', description: 'No sensitive files or debug endpoints discovered.' }
    ],
    logs: [
      { id: 'log-11', timestamp: '14:00:20', level: 'info', message: 'Starting Full Passive Security Baseline scan' },
      { id: 'log-12', timestamp: '14:08:44', level: 'warn', message: 'Strict-Transport-Security header not returned' },
      { id: 'log-13', timestamp: '14:15:30', level: 'warn', message: 'Target can be embedded in third-party iframes (clickjacking risk)' },
      { id: 'log-14', timestamp: '14:22:15', level: 'success', message: 'Scan finished. 3 findings logged.' }
    ]
  },
  {
    id: 'scn-03',
    targetId: 'tgt-02',
    targetName: 'Nexus Cloud API Gateway',
    targetUrl: 'https://api.nexuscloud-demo.io',
    scanType: 'api_security',
    status: 'completed',
    progress: 100,
    startTime: '2026-10-29 08:50:00',
    endTime: '2026-10-29 09:15:20',
    initiatedBy: 'Elena Rostova (DevSecOps Lead)',
    findingsCount: {
      critical: 0,
      high: 1,
      medium: 1,
      low: 1,
      info: 0
    },
    checksRun: [
      { id: 'chk-21', name: 'GraphQL Introspection Audit', category: 'Information Exposure', status: 'failed', description: 'GraphQL introspection enabled on /graphql.' },
      { id: 'chk-22', name: 'CORS Configuration Verification', category: 'CORS & CSP', status: 'failed', description: 'Dynamic origin reflection with credentials allowed.' },
      { id: 'chk-23', name: 'Server Banner & Technology Leakage', category: 'Information Exposure', status: 'warning', description: 'Server and X-Powered-By exposed in response headers.' },
      { id: 'chk-24', name: 'TLS & Cipher Suites', category: 'TLS & SSL', status: 'passed', description: 'Valid wildcard TLS certificate.' }
    ],
    logs: [
      { id: 'log-21', timestamp: '08:50:00', level: 'info', message: 'API Gateway automated passive audit engaged' },
      { id: 'log-22', timestamp: '08:58:10', level: 'error', message: 'Overly permissive CORS detected: reflects foreign origin with credentials' },
      { id: 'log-23', timestamp: '09:07:33', level: 'warn', message: 'Production GraphQL endpoint returns __schema metadata' },
      { id: 'log-24', timestamp: '09:15:20', level: 'success', message: 'Assessment completed.' }
    ]
  }
];

export const INITIAL_EVIDENCES: Evidence[] = [
  {
    id: 'ev-01',
    vulnerabilityId: 'vuln-01',
    vulnerabilityName: 'SQL Injection in Order Tracking ID Parameter',
    targetId: 'tgt-04',
    targetName: 'OmniPay Merchant Checkout',
    type: 'http_log',
    title: 'HTTP Request & Response Latency Log for Blind SQLi',
    description: 'Raw HTTP dump demonstrating sleep timing delta when injecting benchmark payload into the orderId parameter.',
    timestamp: '2026-10-30 10:58',
    author: 'Alex Thorne (VP Security)',
    contentPreview: `GET /api/v1/orders/track?orderId=ORD-99123'+AND+(SELECT+1+FROM+(SELECT(SLEEP(5)))a)--+- HTTP/1.1
Host: checkout.omnimerchant.demo
User-Agent: SentinelAI-PassiveScanner/2.4 (SecurityAudit)
Accept: application/json

HTTP/1.1 200 OK
Date: Fri, 30 Oct 2026 10:58:12 GMT
Content-Type: application/json; charset=utf-8
X-Response-Time: 5042ms

{"status":"error","message":"Order lookup timed out in SQL query execution engine"}`,
    metadata: {
      latencyMs: 5042,
      normalLatencyMs: 44,
      payload: "' AND (SELECT 1 FROM (SELECT(SLEEP(5)))a)-- -"
    }
  },
  {
    id: 'ev-02',
    vulnerabilityId: 'vuln-02',
    vulnerabilityName: 'Exposed .git/ Directory and Version Control Metadata',
    targetId: 'tgt-04',
    targetName: 'OmniPay Merchant Checkout',
    type: 'reproduction_script',
    title: 'Automated Git Metadata Extraction Curl Proof-of-Concept',
    description: 'Shell command and verification script confirming open read access to the git repository config and HEAD.',
    timestamp: '2026-10-30 10:52',
    author: 'SentinelAI Automated Engine',
    contentPreview: `#!/usr/bin/env bash
# PoC: Verify unauthenticated .git/ exposure
TARGET_URL="https://checkout.omnimerchant.demo"

echo "[*] Checking /.git/config..."
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" "$TARGET_URL/.git/config")

if [ "$HTTP_CODE" -eq 200 ]; then
  echo "[!] VULNERABLE: .git/config is accessible!"
  curl -s "$TARGET_URL/.git/config" | head -n 12
else
  echo "[-] Target is not vulnerable (HTTP $HTTP_CODE)"
fi`,
    metadata: {
      httpStatus: 200,
      extractedCommit: '9f81a7b (feat: checkout flow v2)'
    }
  },
  {
    id: 'ev-03',
    vulnerabilityId: 'vuln-04',
    vulnerabilityName: 'CORS Misconfiguration with Arbitrary Origin Reflection',
    targetId: 'tgt-02',
    targetName: 'Nexus Cloud API Gateway',
    type: 'http_log',
    title: 'CORS Origin Reflection Header Response',
    description: 'HTTP inspection verifying the server sends back Access-Control-Allow-Credentials: true with echoed attacker origin.',
    timestamp: '2026-10-29 08:58',
    author: 'Elena Rostova',
    contentPreview: `curl -i -X OPTIONS 'https://api.nexuscloud-demo.io/api/v2/users/me' \\
  -H 'Origin: https://evil-phishing.attacker.com' \\
  -H 'Access-Control-Request-Method: GET'

HTTP/2 200
access-control-allow-origin: https://evil-phishing.attacker.com
access-control-allow-credentials: true
access-control-allow-methods: GET, POST, OPTIONS
access-control-allow-headers: Authorization, Content-Type`,
    metadata: {
      vulnerableHeader: 'Access-Control-Allow-Origin',
      reflectedOrigin: 'https://evil-phishing.attacker.com'
    }
  },
  {
    id: 'ev-04',
    vulnerabilityId: 'vuln-03',
    vulnerabilityName: 'Reflected Cross-Site Scripting (XSS) in Medical Provider Filter',
    targetId: 'tgt-03',
    targetName: 'HealthTrack Patient Portal',
    type: 'assessment_note',
    title: 'XSS Reproduction Assessment Note & DOM Context',
    description: 'Detailed analysis of DOM injection sink and bypass notes for Healthcare AppSec audit.',
    timestamp: '2026-10-27 19:10',
    author: 'Dr. Sarah Lin (Audit Observer)',
    contentPreview: `Assessment Observation:
- Injection Sink: document.getElementById('search-banner').innerHTML = userInput;
- Location: bundle.chunk.app.js:1420
- Payload: \"><svg onload=alert(document.domain)>
- Bypass note: Standard HTML entity filter failed because input was assigned directly to innerHTML in a client-side routing render loop.
- Action: Recommend DOMPurify.sanitize() wrapper or textContent binding.`,
    metadata: {
      framework: 'React / Client-Side InnerHTML',
      sinkFunction: 'innerHTML'
    }
  }
];

export const INITIAL_REPORTS: SecurityReport[] = [
  {
    id: 'rep-01',
    title: 'Q4 Enterprise Web Application Security Assessment',
    targetId: 'tgt-04',
    targetName: 'OmniPay Merchant Checkout',
    targetUrl: 'https://checkout.omnimerchant.demo',
    assessmentDate: '2026-10-30',
    author: 'Alex Thorne (VP Security)',
    status: 'ready',
    format: 'pdf',
    summary: {
      totalVulnerabilities: 3,
      critical: 2,
      high: 0,
      medium: 1,
      low: 0,
      info: 0,
      overallScore: 42,
      executiveSummary: 'The security assessment of OmniPay Merchant Checkout revealed high-severity vulnerabilities requiring immediate remediation before production certification. Primary risks include unauthenticated SQL injection on order lookup endpoints and exposed repository metadata (.git).',
      scope: ['https://checkout.omnimerchant.demo/api/v1/orders/*', 'https://checkout.omnimerchant.demo/login', 'Static assets and server configuration']
    },
    createdAt: '2026-10-30 11:15'
  },
  {
    id: 'rep-02',
    title: 'API Gateway Comprehensive Passive Assessment',
    targetId: 'tgt-02',
    targetName: 'Nexus Cloud API Gateway',
    targetUrl: 'https://api.nexuscloud-demo.io',
    assessmentDate: '2026-10-29',
    author: 'Elena Rostova (DevSecOps Lead)',
    status: 'ready',
    format: 'pdf',
    summary: {
      totalVulnerabilities: 3,
      critical: 0,
      high: 1,
      medium: 1,
      low: 1,
      info: 0,
      overallScore: 84,
      executiveSummary: 'Nexus Cloud API Gateway demonstrated strong cryptographic baselines and TLS 1.3 adherence. Key findings involve overly permissive CORS origins with credentials enabled, and an active GraphQL introspection schema.',
      scope: ['https://api.nexuscloud-demo.io/graphql', 'https://api.nexuscloud-demo.io/api/v2/*', 'Edge ingress proxies']
    },
    createdAt: '2026-10-29 09:30'
  },
  {
    id: 'rep-03',
    title: 'Banking Portal Baseline Security Review',
    targetId: 'tgt-01',
    targetName: 'Apex Financial Portal',
    targetUrl: 'https://portal.apex-finance.demo',
    assessmentDate: '2026-10-28',
    author: 'Marcus Vance (CISO Office)',
    status: 'ready',
    format: 'pdf',
    summary: {
      totalVulnerabilities: 3,
      critical: 0,
      high: 0,
      medium: 1,
      low: 1,
      info: 1,
      overallScore: 72,
      executiveSummary: 'Apex Financial Portal exhibits robust access control architectures. Findings are primarily related to modern HTTP response hardening (HSTS preload requirement, Permissions-Policy, and clickjacking frame protection).',
      scope: ['https://portal.apex-finance.demo/']
    },
    createdAt: '2026-10-28 14:45'
  }
];

export const INITIAL_SETTINGS: AppSettings = {
  profile: {
    name: 'Chief Security Officer',
    email: 'cso@sentinel-ai.internal',
    role: 'Lead Application Security Assessor',
    organization: 'Sentinel Cyber Defense Labs',
    avatarUrl: ''
  },
  theme: 'dark',
  scanner: {
    concurrency: 5,
    timeoutSeconds: 15,
    followRedirects: true,
    userAgent: 'SentinelAI-SecurityAssessor/3.2 (Authorised-Assessment)',
    rateLimitPerSec: 10,
    passiveOnly: true,
    checkSecurityHeaders: true,
    checkTlsConfig: true,
    checkCookieAttributes: true,
    checkExposedFiles: true,
    checkCorsPolicies: true
  },
  notifications: {
    emailAlerts: true,
    scanCompleted: true,
    criticalFound: true,
    weeklyDigest: false
  },
  backend: {
    apiUrl: 'http://127.0.0.1:8000',
    isConnected: false,
    lastPing: undefined
  }
};
