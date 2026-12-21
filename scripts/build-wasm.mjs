import { execFileSync } from 'node:child_process';
import { copyFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const cwd = path.join(root, 'ndn');
if (!process.argv.includes('--runtime-only')) {
  execFileSync('go', ['build', '-trimpath', '-ldflags', '-s -w', '-o', path.join(root, 'public/main.wasm'), './cmd'], {
    cwd, env: { ...process.env, GOOS: 'js', GOARCH: 'wasm' }, stdio: 'inherit',
  });
}
// Use the runtime from the same module-selected Go toolchain as the binary.
const goroot = execFileSync('go', ['env', 'GOROOT'], { cwd, encoding: 'utf8' }).trim();
copyFileSync(path.join(goroot, 'lib/wasm/wasm_exec.js'), path.join(root, 'public/wasm_exec.js'));
