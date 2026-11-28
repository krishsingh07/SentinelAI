import { AIAnalysisResult, Vulnerability } from '../types';

export interface AIAnalysisPromptOptions {
  vulnerability?: Vulnerability;
  customPrompt?: string;
  focusArea?: 'comprehensive' | 'executive_summary' | 'developer_fix' | 'retest_guide';
}

export const aiService = {
  /**
   * Generates AI-assisted vulnerability analysis, explanation, and remediation.
   * Labelled as DEMO AI intelligence; prepared for backend API dispatch: POST /api/ai/analyze
   */
  analyze: async (options: AIAnalysisPromptOptions): Promise<AIAnalysisResult> => {
    const { vulnerability, customPrompt, focusArea = 'comprehensive' } = options;
    
    // Simulate slight AI processing delay (400-800ms) for realistic UX
    await new Promise((resolve) => setTimeout(resolve, 600));

    const vulnName = vulnerability?.name || customPrompt || 'Identified Web Security Vulnerability';
    const cwe = vulnerability?.cwe || 'CWE-Security-Risk';
    const component = vulnerability?.affectedComponent || 'Target Web Application';

    // Contextual intelligent generation
    let simpleExplanation = '';
    let potentialImpact: string[] = [];
    let recommendedRemediation: string[] = [];
    let validationSteps: string[] = [];
    let technicalSummary = '';
    let attackVector = 'Remote Network / Unauthenticated HTTP';
    let affectedLayers: string[] = ['Application Layer (L7)', 'HTTP Transport Security'];

    if (vulnName.toLowerCase().includes('sql') || cwe.includes('89')) {
      simpleExplanation = 
        'SQL Injection happens when a website takes user input and sticks it directly into a database query without checking or sterilizing it first. Imagine giving someone a form that asks for your name, but writing a command that tells the clerk to hand over the keys to the file cabinet—and the clerk simply complies.';
      potentialImpact = [
        'Complete exfiltration of sensitive database records (PII, customer credentials, financial records).',
        'Unauthorized data manipulation: inserting fake administrator records, altering balances or order statuses.',
        'Possible Remote Code Execution (RCE) via database extensions (e.g. xp_cmdshell, SELECT INTO OUTFILE).',
        'Severe regulatory penalties under GDPR, PCI-DSS, and HIPAA for breach of confidential customer data.'
      ];
      recommendedRemediation = [
        'Use Prepared Statements and Parameterized Queries for ALL SQL execution (e.g., PDO, Prisma, SQLAlchemy).',
        'Avoid dynamic string formatting or interpolation (e.g. f"SELECT * FROM users WHERE id = {user_input}").',
        'Apply the Principle of Least Privilege: ensure database service accounts only have permissions needed for normal operations.',
        'Implement an active Web Application Firewall (WAF) rule to drop obvious SQL meta-character payloads.'
      ];
      validationSteps = [
        'Test single quote and comment injection: pass "test\'--" and inspect if the application throws database syntax exceptions or 500 errors.',
        'Perform time-delay verification: pass benchmark/sleep payloads (e.g., SLEEP(5)) and measure whether response latency is throttled.',
        'Confirm parameter binding: verify in source code that ORM queries use bind parameters ($1, ?, :param).'
      ];
      technicalSummary = `Critical Severity finding (${cwe}). Input supplied to ${component} is concatenated directly into SQL queries without parameterized binding, resulting in arbitrary SQL execution.`;
      attackVector = 'Remote Network / Unauthenticated HTTP Request';
      affectedLayers = ['Application Layer (L7)', 'Database Layer (RDBMS)', 'Data Storage'];
    } else if (vulnName.toLowerCase().includes('xss') || cwe.includes('79')) {
      simpleExplanation = 
        'Cross-Site Scripting (XSS) is like an attacker slipping an invisible note with rogue commands into a victim\'s browser through your trusted website. Because the browser believes the command came from your legitimate server, it runs the attacker\'s code without hesitation.';
      potentialImpact = [
        'Session hijacking: attackers steal session cookies or JWT tokens stored in localStorage.',
        'Credential harvesting: injecting deceptive fake login modal overlays over the legitimate portal.',
        'Malicious redirection of users to phishing or malware distribution sites.',
        'Unauthorized client-side actions executed with the victim\'s authenticated privileges.'
      ];
      recommendedRemediation = [
        'Context-aware output encoding: sanitize all dynamic inputs before rendering into HTML, JavaScript, or attribute contexts.',
        'Enforce a strict Content-Security-Policy (CSP): disallow "unsafe-inline" and "unsafe-eval" scripts.',
        'Store sensitive session tokens in HttpOnly, Secure, and SameSite=Lax cookies to make them unreachable to JavaScript.',
        'Use modern front-end frameworks (React, Vue, Angular) which escape strings by default, and never use innerHTML or dangerouslySetInnerHTML without DOMPurify.'
      ];
      validationSteps = [
        'Inject harmless proof of concept: <svg onload=console.log("XSS-Test")> or <b onmouseover=console.warn("xss")>hover</b>.',
        'Check DOM inspector: inspect whether characters (<, >, \', ") are rendered as raw tags or safely HTML-encoded (&lt;, &gt;).',
        'Validate CSP header: confirm that CSP blocks inline script execution when tested in developer console.'
      ];
      technicalSummary = `High Severity vulnerability (${cwe}). User-controlled parameter is rendered directly into client browser DOM without adequate sanitization, permitting arbitrary JavaScript execution.`;
      attackVector = 'Client-Side Reflection / Stored Web Vector';
      affectedLayers = ['Browser DOM (Client)', 'HTTP Response Headers', 'UI Presentation Layer'];
    } else if (vulnName.toLowerCase().includes('cors') || cwe.includes('942')) {
      simpleExplanation = 
        'Cross-Origin Resource Sharing (CORS) is the security rule that stops arbitrary websites from reading your private data on another website. A CORS misconfiguration occurs when your server blindly promises to trust any website that asks, and hands over sensitive personal data with credentials attached.';
      potentialImpact = [
        'Cross-site data exfiltration: malicious websites visited by users can read private API data via JavaScript fetch().',
        'Bypass of internal network boundary protections when intranet APIs reflect external origins.',
        'Account impersonation if sensitive session headers are echoed.'
      ];
      recommendedRemediation = [
        'Never reflect the incoming Origin header blindly into Access-Control-Allow-Origin.',
        'Maintain a strict server-side whitelist of permitted origin domains.',
        'Never set Access-Control-Allow-Credentials: true when Access-Control-Allow-Origin is set to wildcard (*).',
        'Audit preflight OPTIONS handlers across all API gateways.'
      ];
      validationSteps = [
        'Send curl command with header "Origin: https://malicious-example.com" and verify server does not mirror the origin.',
        'Ensure Access-Control-Allow-Credentials is only returned for explicitly approved domains.'
      ];
      technicalSummary = `High Severity configuration defect (${cwe}). Dynamic reflection of untrusted Origin headers with credential authorization enabled permits cross-domain exfiltration.`;
      attackVector = 'Cross-Origin Browser Request';
      affectedLayers = ['API Gateway', 'HTTP Preflight Controls', 'Session Boundaries'];
    } else {
      // General cybersecurity baseline analysis
      simpleExplanation = 
        `This finding represents a web application security deficiency in ${component}. When security controls are not strictly configured, attackers can exploit the gap to gain unauthorized insight into application internals, bypass defenses, or manipulate user sessions.`;
      potentialImpact = [
        'Unauthorized exposure of architectural details, internal system software, and patch versions.',
        'Reduced defense-in-depth posture, increasing susceptibility to secondary exploitation chains.',
        'Failure of compliance audits against OWASP Top 10, ISO 27001, and SOC2 security frameworks.'
      ];
      recommendedRemediation = [
        'Follow hardening baselines: enforce security headers (HSTS, CSP, X-Frame-Options, Permissions-Policy).',
        'Strip unnecessary diagnostic headers (Server, X-Powered-By) at reverse proxy boundary.',
        'Configure least-privilege access and strict input-validation boundaries across all public endpoints.',
        'Automate security unit testing and static analysis in CI/CD pipelines.'
      ];
      validationSteps = [
        'Inspect response headers using cURL or browser developer tools.',
        'Verify that recommended security directive is present with correct parameters.',
        'Ensure application functionality is preserved and no legitimate assets are blocked.'
      ];
      technicalSummary = `Security Finding: ${vulnName} (${cwe}). Assessment of ${component} reveals hardening gaps requiring remediation according to current industry security standards.`;
      attackVector = 'Remote HTTP / Network Configuration';
      affectedLayers = ['HTTP Headers', 'Network Ingress', 'Web Infrastructure'];
    }

    if (focusArea === 'executive_summary') {
      technicalSummary = `EXECUTIVE SUMMARY: Assessment of ${vulnName} on ${component} poses an immediate operational security risk. Remediation should be scheduled within standard patching SLAs.`;
    }

    return {
      id: `ai-res-${Date.now().toString().slice(-4)}`,
      vulnerabilityId: vulnerability?.id,
      vulnerabilityName: vulnName,
      query: customPrompt || vulnName,
      title: `AI Security Assessment: ${vulnName}`,
      simpleExplanation,
      potentialImpact,
      recommendedRemediation,
      validationSteps,
      technicalSummary,
      attackVector,
      affectedLayers,
      generatedAt: new Date().toISOString().replace('T', ' ').substring(0, 19)
    };
  }
};
