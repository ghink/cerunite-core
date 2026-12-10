import { readFile } from 'node:fs/promises';
import { basename, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spellCheckDocument } from 'cspell-lib';
import { sourceFiles } from './source-standards.mjs';

const sourceExtensions = new RegExp([
  String.raw`(?:\.(?:go(?:\.inc)?|[cm]?[jt]sx?|vue|css|html|sql|md|json|ya?ml|py|sh)$`,
  String.raw`|(?:^|[/\\])(?:Makefile|Caddyfile|Dockerfile)(?:\.[^/\\]+)?$)`,
].join(''));
const lockFiles = new Set(['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'go.sum']);
const noticeName = /^(?:LICENSE|LICENCE|COPYING|NOTICE|THIRD_PARTY_NOTICES)(?:\.|$)/i;
const retainedFilenameSpellings = new Map([
  ['apps/account/app/pages/authorize.vue', 'authorize'],
]);

/** 加载标准拼写配置或独立打包的拼写配置 */
export async function spellingSettings() {
  const local = new URL('./cspell.json', import.meta.url);
  try {
    return JSON.parse(await readFile(local, 'utf8'));
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return JSON.parse(await readFile(new URL('../cspell.json', import.meta.url), 'utf8'));
  }
}

/** 列出维护的源名称，但不排除名称中包含锁字的文件 */
export async function spellingFiles(root) {
  return (await sourceFiles(root, sourceExtensions)).filter(path =>
    !lockFiles.has(basename(path)) && !noticeName.test(basename(path)));
}

/** 独立于协议语法，独立检查文件名的第一个方属性 */
export async function inspectFilename(path, settings) {
  const normalised = path.replaceAll('\\', '/');
  const name = basename(normalised);
  const retainedSpelling = [...retainedFilenameSpellings].find(([retainedPath]) =>
    normalised === retainedPath || normalised.endsWith(`/${retainedPath}`))?.[1];
  const text = name.replace(/\.(?:go\.inc|[cm]?[jt]sx?|go|vue|css|html|sql|md|json|ya?ml|py|sh)$/, '');
  const result = await spellCheckDocument(
    { uri: pathToFileURL(resolve(path)).href, text, languageId: 'plaintext' },
    { noConfigSearch: true, forceCheck: true },
    { ...settings, ignoreRegExpList: [], overrides: [] },
  );

  const findings = result.issues.filter(issue => issue.text !== retainedSpelling)
    .map(issue => ({ path, line: 1, rule: 'filename-spelling', word: issue.text }));
  if (result.errors?.length || result.configErrors?.length || result.dictionaryErrors?.size) {
    findings.push({ path, line: 1, rule: 'spelling-configuration' });
  }
  return findings;
}

/** 检查选定的源根目录中的文件名是否得到维护 */
async function main() {
  const args = process.argv.slice(2);
  const config = args.find(value => value.startsWith('--config='))?.slice('--config='.length);
  const settings = config ? JSON.parse(await readFile(resolve(config), 'utf8')) : await spellingSettings();
  const roots = args.filter(value => !value.startsWith('--config=') && value !== '--json');
  const paths = new Set();
  for (const root of roots.length ? roots : ['.']) {
    for (const path of await spellingFiles(root)) paths.add(path);
  }

  const findings = [];
  for (const path of paths) findings.push(...await inspectFilename(path, settings));
  if (args.includes('--json')) console.log(JSON.stringify(findings));
  else {
    for (const finding of findings) console.error(`${finding.path}:1: ${finding.rule} ${finding.word ?? ''}`);
    console.log(`Filename spelling: ${findings.length} findings`);
  }
  if (findings.length) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
