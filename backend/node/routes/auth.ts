import { Router, Request, Response } from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import { getOne, execute } from '../config/db';
import { ENV } from '../config/env';
import { authenticateJWT } from '../middleware/auth';
import { authLimiter } from '../middleware/rateLimiter';
import { validateBody } from '../middleware/validation';
import { recordAuditLog } from '../middleware/auditLogger';

const router = Router();

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(6)
});

const registerSchema = z.object({
  name: z.string().min(2),
  email: z.string().email(),
  password: z.string().min(8),
  organization: z.string().optional()
});

router.post('/login', authLimiter, validateBody(loginSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const { email, password } = req.body;

    const user = await getOne<{
      id: string;
      name: string;
      email: string;
      password_hash: string;
      role: 'admin' | 'security_lead' | 'assessor' | 'viewer';
      organization: string;
    }>('SELECT * FROM users WHERE email = ?', [email.toLowerCase().trim()]);

    if (!user) {
      res.status(401).json({ success: false, message: 'Invalid credentials or user does not exist.' });
      return;
    }

    const isMatch = await bcrypt.compare(password, user.password_hash);
    if (!isMatch) {
      res.status(401).json({ success: false, message: 'Invalid credentials.' });
      return;
    }

    // Update last login
    await execute('UPDATE users SET last_login = ? WHERE id = ?', [new Date().toISOString(), user.id]);

    const tokenPayload = {
      id: user.id,
      name: user.name,
      email: user.email,
      role: user.role,
      organization: user.organization
    };

    const token = jwt.sign(tokenPayload, ENV.JWT_SECRET, { expiresIn: '24h' });

    await recordAuditLog(req, 'USER_LOGIN', 'users', user.id, `User logged in: ${user.email}`);

    res.json({
      success: true,
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
        organization: user.organization
      }
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/register', authLimiter, validateBody(registerSchema), async (req: Request, res: Response): Promise<void> => {
  try {
    const { name, email, password, organization } = req.body;

    const existing = await getOne('SELECT id FROM users WHERE email = ?', [email.toLowerCase().trim()]);
    if (existing) {
      res.status(409).json({ success: false, message: 'A user with this email address already exists.' });
      return;
    }

    const salt = await bcrypt.genSalt(10);
    const passwordHash = await bcrypt.hash(password, salt);
    const id = `usr-${Date.now()}`;

    await execute(
      `INSERT INTO users (id, name, email, password_hash, role, organization, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [id, name, email.toLowerCase().trim(), passwordHash, 'assessor', organization || 'Security Audit Team', new Date().toISOString()]
    );

    await recordAuditLog(req, 'USER_REGISTER', 'users', id, `New user registered: ${email}`);

    res.status(201).json({
      success: true,
      message: 'User registered successfully. You may now log in.'
    });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.get('/me', authenticateJWT, async (req: Request, res: Response): Promise<void> => {
  try {
    const user = await getOne<{
      id: string;
      name: string;
      email: string;
      role: string;
      organization: string;
      last_login: string;
    }>('SELECT id, name, email, role, organization, last_login FROM users WHERE id = ?', [req.user!.id]);

    if (!user) {
      res.status(404).json({ success: false, message: 'User record not found.' });
      return;
    }

    res.json({ success: true, user });
  } catch (err: any) {
    res.status(500).json({ success: false, message: err.message });
  }
});

router.post('/logout', authenticateJWT, async (req: Request, res: Response): Promise<void> => {
  await recordAuditLog(req, 'USER_LOGOUT', 'users', req.user!.id, 'User logged out');
  res.json({ success: true, message: 'Logged out successfully.' });
});

export default router;
