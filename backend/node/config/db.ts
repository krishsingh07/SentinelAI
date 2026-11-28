import sqlite3 from 'sqlite3';
import bcrypt from 'bcryptjs';
import { ENV } from './env';

const db = new sqlite3.Database(ENV.DATABASE_FILE, (err) => {
  if (err) {
    console.error('[DB Error] Failed to connect to SQLite database:', err.message);
  } else {
    console.log(`[DB] Connected to SQLite database at: ${ENV.DATABASE_FILE}`);
  }
});

// Enable SQLite foreign keys and WAL mode for performance
db.run('PRAGMA foreign_keys = ON;');
db.run('PRAGMA journal_mode = WAL;');

// Promise-based query helpers
export const query = <T = any>(sql: string, params: any[] = []): Promise<T[]> => {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) return reject(err);
      resolve((rows || []) as T[]);
    });
  });
};

export const getOne = <T = any>(sql: string, params: any[] = []): Promise<T | null> => {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) return reject(err);
      resolve((row || null) as T | null);
    });
  });
};

export const execute = (sql: string, params: any[] = []): Promise<{ lastID: number; changes: number }> => {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function (err) {
      if (err) return reject(err);
      resolve({ lastID: this.lastID, changes: this.changes });
    });
  });
};

export const initDatabase = async (): Promise<void> => {
  console.log('[DB] Running database migrations and schema checks...');

  // Users Table
  await execute(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'assessor',
      organization TEXT DEFAULT 'Sentinel Cyber Defense Labs',
      created_at TEXT NOT NULL,
      last_login TEXT
    );
  `);

  // Targets Table
  await execute(`
    CREATE TABLE IF NOT EXISTS targets (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      url TEXT NOT NULL,
      environment TEXT NOT NULL DEFAULT 'production',
      description TEXT,
      authorization_status TEXT NOT NULL DEFAULT 'pending',
      authorized_by TEXT,
      authorization_date TEXT,
      created_by TEXT,
      risk_score INTEGER DEFAULT 100,
      tags TEXT,
      created_at TEXT NOT NULL,
      last_scan_date TEXT
    );
  `);

  // Scans Table
  await execute(`
    CREATE TABLE IF NOT EXISTS scans (
      id TEXT PRIMARY KEY,
      target_id TEXT NOT NULL,
      scan_type TEXT NOT NULL,
      is_simulated INTEGER DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'queued',
      progress INTEGER DEFAULT 0,
      start_time TEXT NOT NULL,
      end_time TEXT,
      initiated_by TEXT,
      critical_count INTEGER DEFAULT 0,
      high_count INTEGER DEFAULT 0,
      medium_count INTEGER DEFAULT 0,
      low_count INTEGER DEFAULT 0,
      info_count INTEGER DEFAULT 0,
      logs TEXT,
      ml_advisory TEXT,
      FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
    );
  `);

  try {
    await execute('ALTER TABLE scans ADD COLUMN ml_advisory TEXT;');
  } catch {
    // Column already exists
  }

  try {
    await execute('ALTER TABLE targets ADD COLUMN is_archived INTEGER DEFAULT 0;');
  } catch {
    // Column already exists
  }
  try {
    await execute('ALTER TABLE targets ADD COLUMN archived_at TEXT;');
  } catch {
    // Column already exists
  }
  try {
    await execute('ALTER TABLE targets ADD COLUMN previous_authorization_status TEXT;');
  } catch {
    // Column already exists
  }

  // Scan Checks Table
  await execute(`
    CREATE TABLE IF NOT EXISTS scan_checks (
      id TEXT PRIMARY KEY,
      scan_id TEXT NOT NULL,
      name TEXT NOT NULL,
      category TEXT NOT NULL,
      status TEXT NOT NULL,
      severity TEXT NOT NULL,
      description TEXT,
      evidence TEXT,
      explanation TEXT,
      remediation TEXT,
      timestamp TEXT NOT NULL,
      FOREIGN KEY (scan_id) REFERENCES scans (id) ON DELETE CASCADE
    );
  `);

  // Vulnerabilities Table
  await execute(`
    CREATE TABLE IF NOT EXISTS vulnerabilities (
      id TEXT PRIMARY KEY,
      target_id TEXT NOT NULL,
      scan_id TEXT,
      name TEXT NOT NULL,
      severity TEXT NOT NULL,
      category TEXT NOT NULL,
      cwe TEXT,
      owasp TEXT,
      cvss_score REAL DEFAULT 0.0,
      cvss_vector TEXT,
      status TEXT NOT NULL DEFAULT 'open',
      reproducibility_status TEXT NOT NULL DEFAULT 'reproducible',
      validation_status TEXT NOT NULL DEFAULT 'validated',
      affected_component TEXT,
      url_path TEXT,
      parameter TEXT,
      description TEXT,
      risk_explanation TEXT,
      reproduction_steps TEXT,
      recommended_remediation TEXT,
      assigned_to TEXT,
      remediation_deadline TEXT,
      discovery_date TEXT NOT NULL,
      is_simulated INTEGER DEFAULT 0,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
    );
  `);

  // Vulnerability History Table
  await execute(`
    CREATE TABLE IF NOT EXISTS vulnerability_history (
      id TEXT PRIMARY KEY,
      vulnerability_id TEXT NOT NULL,
      user_id TEXT,
      user_name TEXT,
      action TEXT NOT NULL,
      details TEXT,
      timestamp TEXT NOT NULL,
      FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities (id) ON DELETE CASCADE
    );
  `);

  // Evidence Table
  await execute(`
    CREATE TABLE IF NOT EXISTS evidence (
      id TEXT PRIMARY KEY,
      target_id TEXT NOT NULL,
      vulnerability_id TEXT,
      type TEXT NOT NULL,
      title TEXT NOT NULL,
      description TEXT,
      content_preview TEXT,
      file_path TEXT,
      author TEXT,
      timestamp TEXT NOT NULL,
      FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
    );
  `);

  // Incidents Table
  await execute(`
    CREATE TABLE IF NOT EXISTS incidents (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      target_id TEXT NOT NULL,
      vulnerability_id TEXT,
      severity TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open',
      assigned_to TEXT,
      assigned_name TEXT,
      deadline TEXT,
      description TEXT,
      action_plan TEXT,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
    );
  `);

  // Notifications Table
  await execute(`
    CREATE TABLE IF NOT EXISTS notifications (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      type TEXT NOT NULL DEFAULT 'info',
      is_read INTEGER DEFAULT 0,
      timestamp TEXT NOT NULL
    );
  `);

  // Audit Logs Table
  await execute(`
    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      user_id TEXT,
      user_email TEXT,
      action TEXT NOT NULL,
      resource TEXT NOT NULL,
      resource_id TEXT,
      details TEXT,
      ip_address TEXT,
      timestamp TEXT NOT NULL
    );
  `);

  // Reports Table
  await execute(`
    CREATE TABLE IF NOT EXISTS reports (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      target_id TEXT NOT NULL,
      target_name TEXT,
      author TEXT,
      assessment_date TEXT NOT NULL,
      status TEXT DEFAULT 'ready',
      summary_json TEXT,
      created_at TEXT NOT NULL,
      FOREIGN KEY (target_id) REFERENCES targets (id) ON DELETE CASCADE
    );
  `);

  if (process.env.NODE_ENV !== 'production') {
    const defaultAdminEmail = (process.env.DEFAULT_ADMIN_EMAIL || 'abcdemo@gmail.com').trim();
    const defaultAdminPassword = (process.env.DEFAULT_ADMIN_PASSWORD || 'demo@1234567').trim();

    const existingUser = await getOne<{ id: string }>('SELECT id FROM users WHERE email = ? LIMIT 1', [defaultAdminEmail.toLowerCase()]);
    const salt = await bcrypt.genSalt(10);
    const passwordHash = await bcrypt.hash(defaultAdminPassword, salt);

    if (!existingUser) {
      await execute(
        `INSERT INTO users (id, name, email, password_hash, role, organization, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
        [
          'usr-admin-local',
          'Chief Security Officer',
          defaultAdminEmail.toLowerCase(),
          passwordHash,
          'admin',
          'Sentinel Cyber Defense Labs',
          new Date().toISOString()
        ]
      );

      console.log('[DB] Seeded default local administrator account.');
    } else {
      await execute(
        'UPDATE users SET password_hash = ?, role = ? WHERE id = ?',
        [passwordHash, 'admin', existingUser.id]
      );
    }

    const localLabTarget = await getOne<{ id: string }>('SELECT id FROM targets WHERE url = ? LIMIT 1', ['http://127.0.0.1:5173/']);
    if (!localLabTarget) {
      await execute(
        `INSERT INTO targets (id, name, url, environment, description, authorization_status, authorized_by, authorization_date, risk_score, tags, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          'tgt-local-lab',
          'World Monitor Local Lab',
          'http://127.0.0.1:5173/',
          'development',
          'Owner-authorized local monitoring web application for passive academic evaluation.',
          'authorized',
          'Local Lab Administrator',
          new Date().toISOString().split('T')[0],
          100,
          'local-lab, owner-authorized',
          new Date().toISOString().split('T')[0]
        ]
      );
      console.log('[DB] Seeded World Monitor Local Lab target.');
    }

    const existingTarget = await getOne<{ id: string }>('SELECT id FROM targets LIMIT 1');
    if (!existingTarget) {
      await execute(
        `INSERT INTO targets (id, name, url, environment, description, authorization_status, authorized_by, authorization_date, risk_score, tags, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          'tgt-dev-01',
          'Local Demo Target',
          'https://example.com',
          'staging',
          'Development-only placeholder target for local testing and UI verification.',
          'authorized',
          'Local Developer',
          new Date().toISOString().split('T')[0],
          72,
          'local, demo',
          new Date().toISOString().split('T')[0]
        ]
      );

      console.log('[DB] Seeded a non-production demo target for local development.');
    }
  }

  console.log('[DB] Database initialization complete.');
};

export { db };
