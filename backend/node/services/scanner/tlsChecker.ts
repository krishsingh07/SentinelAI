import tls from 'tls';
import { URL } from 'url';

export interface TLSInspectionResult {
  hasTls: boolean;
  authorized: boolean;
  protocol?: string;
  cipherName?: string;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  fingerprint?: string;
  error?: string;
}

export const inspectTLS = async (targetUrl: string, timeoutMs: number = 7000): Promise<TLSInspectionResult> => {
  return new Promise((resolve) => {
    try {
      const parsed = new URL(targetUrl);
      if (parsed.protocol !== 'https:') {
        return resolve({
          hasTls: false,
          authorized: false,
          error: 'Target URL does not use HTTPS'
        });
      }

      const host = parsed.hostname;
      const port = parsed.port ? parseInt(parsed.port, 10) : 443;

      let resolved = false;

      const socket = tls.connect(
        {
          host,
          port,
          servername: host,
          rejectUnauthorized: false, // We inspect even untrusted certificates to report on them
          timeout: timeoutMs
        },
        () => {
          if (resolved) return;
          resolved = true;

          const cert = socket.getPeerCertificate(true);
          const authorized = socket.authorized;
          const protocol = socket.getProtocol() || undefined;
          const cipher = socket.getCipher();

          socket.end();

          if (!cert || Object.keys(cert).length === 0) {
            return resolve({
              hasTls: true,
              authorized: false,
              error: 'No peer certificate presented'
            });
          }

          const validToDate = new Date(cert.valid_to);
          const daysRemaining = Math.floor((validToDate.getTime() - Date.now()) / (1000 * 60 * 60 * 24));

          const issuerStr = cert.issuer ? (cert.issuer.O ? `${cert.issuer.O} (${cert.issuer.CN || ''})` : cert.issuer.CN || 'Unknown') : 'Unknown';
          const subjectStr = cert.subject ? (cert.subject.CN || cert.subject.O || host) : host;

          resolve({
            hasTls: true,
            authorized,
            protocol,
            cipherName: cipher?.name,
            issuer: issuerStr,
            subject: subjectStr,
            validFrom: cert.valid_from,
            validTo: cert.valid_to,
            daysRemaining,
            fingerprint: cert.fingerprint256 || cert.fingerprint
          });
        }
      );

      socket.on('error', (err) => {
        if (!resolved) {
          resolved = true;
          resolve({
            hasTls: false,
            authorized: false,
            error: err.message
          });
        }
      });

      socket.on('timeout', () => {
        if (!resolved) {
          resolved = true;
          socket.destroy();
          resolve({
            hasTls: false,
            authorized: false,
            error: `TLS connection timed out after ${timeoutMs}ms`
          });
        }
      });
    } catch (err: any) {
      resolve({
        hasTls: false,
        authorized: false,
        error: err.message || 'Invalid target URL format'
      });
    }
  });
};
