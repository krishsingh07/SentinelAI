import { Router, Request, Response } from 'express';
import { query, execute } from '../config/db';
import { authenticateJWT } from '../middleware/auth';

const router = Router();
router.use(authenticateJWT);

router.get('/', async (req: Request, res: Response): Promise<void> => {
  try {
    const notifications = await query(
      'SELECT * FROM notifications WHERE user_id = ? OR user_id IS NULL ORDER BY timestamp DESC LIMIT 30',
      [req.user!.id]
    );

    const formatted = notifications.map((n) => ({
      id: n.id,
      title: n.title,
      message: n.message,
      type: n.type,
      isRead: n.is_read === 1,
      timestamp: n.timestamp
    }));

    res.json({ success: true, data: formatted });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.put('/:id/read', async (req: Request, res: Response): Promise<void> => {
  try {
    await execute('UPDATE notifications SET is_read = 1 WHERE id = ?', [req.params.id]);
    res.json({ success: true, message: 'Notification marked as read.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.put('/mark-all-read', async (req: Request, res: Response): Promise<void> => {
  try {
    await execute('UPDATE notifications SET is_read = 1 WHERE user_id = ? OR user_id IS NULL', [req.user!.id]);
    res.json({ success: true, message: 'All notifications marked as read.' });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

export default router;
