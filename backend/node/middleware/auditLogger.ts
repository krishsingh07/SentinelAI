import { Request } from 'express';
import { execute } from '../config/db';

export const recordAuditLog = async (
  req: Request,
  action: string,
  resource: string,
  resourceId?: string,
  details?: string
): Promise<void> => {
  try {
    const id = `aud-${Date.now()}-${Math.random().toString(36).substring(2, 6)}`;
    const userId = req.user?.id || 'anonymous';
    const userEmail = req.user?.email || 'unauthenticated';
    const ipAddress = (req.headers['x-forwarded-for'] as string) || req.socket.remoteAddress || '127.0.0.1';
    const timestamp = new Date().toISOString();

    await execute(
      `INSERT INTO audit_logs (id, user_id, user_email, action, resource, resource_id, details, ip_address, timestamp)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [id, userId, userEmail, action, resource, resourceId || null, details || null, ipAddress, timestamp]
    );
  } catch (err) {
    console.error('[Audit Log Error] Failed to write audit record:', err);
  }
};
