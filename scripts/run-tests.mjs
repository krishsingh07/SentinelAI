import { existsSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const projectRoot = resolve(fileURLToPath(new URL('..', import.meta.url)));
const python = process.platform === 'win32'
  ? resolve(projectRoot, 'backend', 'python', '.venv', 'Scripts', 'python.exe')
  : resolve(projectRoot, 'backend', 'python', '.venv', 'bin', 'python');

if (!existsSync(python)) {
  console.error(`Backend Python environment not found: ${python}`);
  console.error('Create it and install backend test dependencies:');
  console.error('  python -m venv backend\\python\\.venv');
  console.error('  backend\\python\\.venv\\Scripts\\python.exe -m pip install -r backend\\python\\requirements-dev.txt');
  process.exit(1);
}

const result = spawnSync(python, ['-m', 'pytest', '-q', 'tests'], {
  cwd: resolve(projectRoot, 'backend', 'python'),
  stdio: 'inherit',
});

if (result.error) {
  console.error(`Could not run backend tests: ${result.error.message}`);
  process.exit(1);
}

process.exit(result.status ?? 1);
