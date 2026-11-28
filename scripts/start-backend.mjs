import { existsSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { resolve } from 'node:path';

const projectRoot = process.cwd();
const python = process.platform === 'win32'
  ? resolve(projectRoot, 'backend', 'python', '.venv', 'Scripts', 'python.exe')
  : resolve(projectRoot, 'backend', 'python', '.venv', 'bin', 'python');

if (!existsSync(python)) {
  console.error(`Backend Python environment not found: ${python}`);
  console.error('From the repository root, create it and install backend dependencies:');
  console.error('  python -m venv backend\\python\\.venv');
  console.error('  backend\\python\\.venv\\Scripts\\python.exe -m pip install -r backend\\python\\requirements-dev.txt');
  process.exit(1);
}

const migration = spawnSync(
  python,
  ['-m', 'alembic', '-c', 'backend/python/alembic.ini', 'upgrade', 'head'],
  { cwd: projectRoot, stdio: 'inherit' },
);

if (migration.error) {
  console.error(`Could not run Alembic with the backend environment: ${migration.error.message}`);
  process.exit(1);
}

if (migration.status !== 0) {
  process.exit(migration.status ?? 1);
}

const server = spawn(
  python,
  ['-m', 'uvicorn', 'app.main:app', '--app-dir', 'backend/python', '--host', '127.0.0.1', '--port', '8000', '--reload'],
  { cwd: projectRoot, stdio: 'inherit' },
);

let stopping = false;
const stopServer = (signal) => {
  if (!stopping) {
    stopping = true;
    server.kill(signal);
  }
};

process.on('SIGINT', () => stopServer('SIGINT'));
process.on('SIGTERM', () => stopServer('SIGTERM'));

server.on('error', (error) => {
  console.error(`Could not start FastAPI with the backend environment: ${error.message}`);
  process.exitCode = 1;
});

server.on('exit', (code) => {
  process.exitCode = code ?? 1;
});
