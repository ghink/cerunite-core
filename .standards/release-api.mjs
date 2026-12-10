import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual, parseArgs } from 'node:util';
import { breaking, compare, describe, fingerprint } from './api-review/difference.mjs';
import { collectors } from './api-review/surfaces.mjs';

const support = fileURLToPath(new URL('../', import.meta.url));
const fingerprintFile = 'api-fingerprint.json';
const releaseTag = 'v[0-9]*';
/** 运行 Git 对一个产品仓库进行操作，但不修改其状态 */
function git(repository, args) {
  return execFileSync('git', ['-C', repository, ...args], { cwd: support, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
}

/** 查找当前产品在候选提交之前最近的发布标签 */
export function precedingReleaseTag(repository, readGit = git, candidate = 'HEAD') {
  let revision = candidate;

  try {
    readGit(repository, ['describe', '--tags', '--match', releaseTag, '--exact-match', candidate]);
    revision = `${candidate}^`;
  } catch {
    // 候选提交没有发布标签时，从该提交向前查找
  }

  try { return readGit(repository, ['describe', '--tags', '--match', releaseTag, '--abbrev=0', revision]); } catch { return undefined; }
}

/** 用相同的采集规则读取上一个发布标签的公共接口 */
export async function releaseBaseline(repository, collect, readGit = git, candidate = 'HEAD') {
  const tag = precedingReleaseTag(repository, readGit, candidate);
  if (!tag) return undefined;
  const surface = await withArchivedSource(repository, `refs/tags/${tag}`, readGit, collect);
  return { tag, surface };
}

/** 解包指定的 Git 修订，在临时目录内检查该版本的源码 */
async function withArchivedSource(repository, revision, readGit, inspect) {
  const scratch = await mkdtemp(resolve(tmpdir(), 'cerunite-release-'));
  try {
    const archive = resolve(scratch, 'release.tar');
    const source = resolve(scratch, 'source');
    await mkdir(source);
    readGit(repository, ['archive', '--format=tar', '--output', archive, revision]);
    execFileSync('tar', ['-xf', archive, '-C', source]);
    return await inspect(source);
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}

/** 读取仓库当前的接口摘要，首次采集前返回空值 */
export async function readFingerprint(directory) {
  try {
    return JSON.parse(await readFile(resolve(directory, 'contracts', fingerprintFile), 'utf8'));
  } catch (failure) {
    if (failure.code === 'ENOENT') return undefined;
    throw failure;
  }
}

/** 按类别比较当前源码与仓库中的接口摘要 */
export function assess(name, saved, surface) {
  const current = fingerprint(surface);
  if (isDeepStrictEqual(saved, current)) return { ok: true, lines: [`${name}: API fingerprint matches`] };

  const lines = [];
  if (saved && typeof saved === 'object' && !Array.isArray(saved)) {
    const categories = new Set([...Object.keys(saved), ...Object.keys(current)]);
    for (const category of [...categories].sort()) {
      if (!isDeepStrictEqual(saved[category], current[category])) lines.push(`${name}: API differs in ${category}`);
    }
  } else {
    lines.push(`${name}: missing or invalid API fingerprint`);
  }
  lines.push(`  review the interface and refresh its fingerprint with --capture --repository=${name}`);
  return { ok: false, lines };
}

/** 原子替换当前接口摘要，避免中断时留下不完整的契约 */
export async function capture(name, directory, surface) {
  const contracts = resolve(directory, 'contracts');
  await mkdir(contracts, { recursive: true });
  const scratch = await mkdtemp(resolve(contracts, '.capture-'));
  try {
    const file = resolve(scratch, fingerprintFile);
    await writeFile(file, `${JSON.stringify(fingerprint(surface), null, 2)}\n`);
    await rename(file, resolve(contracts, fingerprintFile));
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
  return { ok: true, lines: [`${name}: wrote contracts/${fingerprintFile}`] };
}

/** 核对候选提交的摘要，并按上一个发布标签列出具体接口差异 */
export function assessRelease(name, saved, surface, released) {
  const result = assess(name, saved, surface);
  if (!released) {
    result.lines.unshift(`${name}: first release, using the candidate's API fingerprint`);
    return result;
  }

  const changes = compare(released.surface, surface);
  const incompatible = changes.filter(breaking);
  result.lines.push(`${name}: compared with ${released.tag}, ${changes.length} changes, ${incompatible.length} breaking`, ...changes.map(describe));
  return result;
}

/** 对同一提交的源码和摘要运行发布检查，避免工作区改动影响结果 */
export async function reviewRelease(name, directory, collect, readGit = git) {
  const candidate = readGit(directory, ['rev-parse', '--verify', 'HEAD^{commit}']);
  const released = await releaseBaseline(directory, collect, readGit, candidate);
  return withArchivedSource(directory, candidate, readGit, async source => {
    const saved = await readFingerprint(source);
    if (!saved) return { ok: false, lines: [`${name}: candidate ${candidate} has no committed API fingerprint`] };
    const result = assessRelease(name, saved, await collect(source), released);
    result.lines.unshift(`${name}: release candidate ${candidate}`);
    return result;
  });
}

/** 输出各产品的当前接口类别数和条目总数 */
export function baselineTable(fingerprints) {
  const rows = ['| Repository | Categories | Entries |', '| --- | ---: | ---: |'];
  for (const [name, saved] of Object.entries(fingerprints)) {
    if (!saved) {
      rows.push(`| ${name} | missing | |`);
      continue;
    }
    const categories = Object.values(saved);
    const entries = categories.reduce((total, category) => total + category.entries, 0);
    rows.push(`| ${name} | ${categories.length} | ${entries} |`);
  }
  return rows.join('\n');
}

/** 执行选定的检查或摘要更新，并向调用方返回退出状态 */
async function main() {
  const { values } = parseArgs({ options: {
    repository: { type: 'string' }, root: { type: 'string' }, check: { type: 'boolean' },
    release: { type: 'boolean' }, capture: { type: 'boolean' }, table: { type: 'boolean' },
  } });
  const selected = values.repository;
  if (selected !== undefined && !Object.hasOwn(collectors, selected)) {
    throw new Error(`Unknown repository: ${selected}`);
  }
  if ((values.capture || values.root) && !selected) throw new Error('Use --repository to select one product');
  if ([values.check, values.release, values.capture, values.table].filter(Boolean).length > 1) {
    throw new Error('Choose one of --check, --release, --capture or --table');
  }

  const fingerprints = {};
  for (const name of selected ? [selected] : Object.keys(collectors)) {
    const directory = values.root ? resolve(values.root) : resolve(support, '../project', name);
    if (values.table) {
      fingerprints[name] = await readFingerprint(directory);
      continue;
    }
    const result = await review(name, directory, values);
    for (const line of result.lines) (result.ok ? console.log : console.error)(line);
    if (!result.ok) process.exitCode = 1;
  }

  if (values.table) console.log(baselineTable(fingerprints));
}

/** 从指定仓库的工作区或发布提交读取需要检查的接口 */
async function review(name, directory, options) {
  if (options.release) return reviewRelease(name, directory, collectors[name]);
  const surface = await collectors[name](directory);
  if (options.capture) return capture(name, directory, surface);
  return assess(name, await readFingerprint(directory), surface);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    await main();
  } catch (failure) {
    console.error(failure.message);
    process.exitCode = 1;
  }
}
