import { Router, Request, Response } from 'express';
import { query } from '../config/db';
import { authenticateJWT, requireRole } from '../middleware/auth';

const router = Router();
router.use(authenticateJWT);

router.get('/', requireRole(['admin', 'security_lead']), async (req: Request, res: Response): Promise<void> => {
  try {
    const logs = await query('SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT 100');
    res.json({ success: true, data: logs });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
