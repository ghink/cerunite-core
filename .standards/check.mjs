import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

/** 在独立产品检查过程中执行一个验证命令 */
function run(command, args, root) {
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit' });
  if (result.error || result.status !== 0) {
    if (result.error) console.error(`${command} could not start`);
    process.exit(result.status ?? 1);
  }
}

/** 验证捆绑的工具并检查所选产品的源代码 */
async function main() {
  const bundle = dirname(fileURLToPath(import.meta.url));
  const root = resolve(bundle, '..');
  const manifest = JSON.parse(await readFile(resolve(bundle, 'manifest.json'), 'utf8'));
  const sourceDigest = createHash('sha256').update(JSON.stringify(manifest.files)).digest('hex');
  if (manifest.version !== 2 || manifest.sourceDigest !== sourceDigest) {
    console.error('standards manifest version or source digest differs');
    process.exit(1);
  }
  for (const [path, expected] of Object.entries(manifest.files)) {
    const actual = createHash('sha256').update(await readFile(resolve(bundle, path))).digest('hex');
    if (actual !== expected) {
      console.error(`standards snapshot changed: ${path}`);
      process.exit(1);
    }
  }

  if (Object.hasOwn(manifest.files, 'release-api.mjs')) {
    const reviewer = resolve(bundle, 'release-api.mjs');
    run(process.execPath, [reviewer, '--check', `--repository=${manifest.project}`, `--root=${root}`], root);
  }
  run(process.execPath, ['--test', resolve(bundle, 'source-standards.test.mjs')], root);
  run(process.execPath, ['--test', resolve(bundle, 'sql-standards.test.mjs')], root);
  run(process.execPath, ['--test', resolve(bundle, 'infrastructure-standards.test.mjs')], root);
  run(process.execPath, ['--test', resolve(bundle, 'spelling.test.mjs')], root);

  run(process.execPath, [resolve(bundle, 'spelling.mjs'), `--config=${resolve(bundle, 'cspell.json')}`, '.'], root);
  run(process.execPath, [resolve(bundle, 'infrastructure-standards.mjs'), `--config=${resolve(bundle, 'cspell.json')}`, '.'], root);
  run(process.execPath, [resolve(bundle, 'sql-standards.mjs'), `--config=${resolve(bundle, 'cspell.json')}`, '.'], root);
  if (manifest.go) {
    run('go', ['test', resolve(bundle, 'standards/main.go'), resolve(bundle, 'standards/main_test.go')], root);
    run('go', ['run', resolve(bundle, 'standards/main.go'), '-project', manifest.project, '-format', '.'], root);
  }
  if (manifest.script) {
    run(process.execPath, [resolve(bundle, 'source-standards.mjs'), `--project=${manifest.project}`, '.'], root);
  }
  run(process.execPath, [
    resolve(bundle, 'node_modules/cspell/bin.mjs'), '--no-progress', '--no-config-search', '--config', resolve(bundle, 'cspell.json'),
  ], root);
}

await main();
