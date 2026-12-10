import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFile, readdir } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { publicDeclarations } from './declarations.mjs';

const inventoryPath = fileURLToPath(new URL('../api-surface/main.go', import.meta.url));

/** 以一种模式运行源根目录的 Go 清单，并解析其输出内容 */
function inventory(root, mode) {
  const options = { cwd: root, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 };
  return JSON.parse(execFileSync('go', ['run', inventoryPath, '--root', root, mode], options));
}

/** 读取一个包含仓库信息的 JSON 文件 */
async function json(root, path) {
  return JSON.parse(await readFile(resolve(root, path), 'utf8'));
}

/** 移除声明中的布局，仅格式调整可能会改变内容 */
function flat(text) {
  return text.replace(/\s+/g, ' ').trim();
}

/** 收集具有不同键的条目，并对重复的键进行编号 */
function keyed(pairs) {
  const entries = {};

  for (const [name, value] of pairs) {
    let key = name;
    for (let count = 2; Object.hasOwn(entries, key); count++) key = `${name} (${count})`;
    entries[key] = value;
  }

  return entries;
}

/** 描述每个已注册的方法和路径，以及请求通过这些路径时的保护机制 */
async function routes(root) {
  const manifest = await json(root, 'internal/handler/testdata/routes.json');
  return keyed(manifest.map(route =>
    [`${route.method} ${route.path}`, `guards ${route.guards.join(', ') || 'none'}`]));
}

/** 通过类型、默认值和覆盖环境变量来描述后端中的每个设置 */
async function configuration(root) {
  const described = await json(root, 'contracts/configuration.json');
  const settings = described.keys.map(key =>
    [key.key, `type ${key.type}; default ${JSON.stringify(key.default ?? null)}; environment ${key.environment ?? 'none'}`]);
  return keyed([['environment prefix', described.environment_prefix], ...settings]);
}

/** 通过类别和 HTTP 状态描述每个公共失败代码 */
async function failures(root, path) {
  return keyed((await json(root, path)).map(entry => [entry.code, `${entry.kind} ${entry.status}`]));
}

/** 描述协议端点每次失败时的 OAuth 错误代码 */
async function protocolFailures(root) {
  const described = await json(root, 'contracts/oauth-errors.json');
  const faults = described.faults.map(entry => [`fault ${entry.fault}`, `${entry.error} ${entry.status}`]);
  const statuses = described.statuses.map(entry => [`status ${entry.status}`, entry.error]);
  return keyed([...faults, ...statuses]);
}

/** 计算后端嵌入的每个 SQL 迁移文件的摘要 */
async function migrations(root) {
  const directory = resolve(root, 'internal/infra/database/migrations');
  const scripts = (await readdir(directory)).filter(name => name.endsWith('.sql')).sort();
  const entries = await Promise.all(scripts.map(async name =>
    [name, createHash('sha256').update(await readFile(resolve(directory, name))).digest('hex')]));
  return keyed(entries);
}

/** 收集后端提供的信息：路由、设置、失败记录、命令行、协议名称以及迁移数据 */
export async function collectCore(root) {
  const names = inventory(root, '--wire');
  return {
    routes: await routes(root),
    configuration: await configuration(root),
    errors: await failures(root, 'contracts/error-codes.json'),
    'protocol errors': await protocolFailures(root),
    'command line': await json(root, 'contracts/command-line.json'),
    'wire fields': keyed(names.fields.map(entry => [`${entry.path}#${entry.name}`, flat(entry.signature)])),
    'response members': keyed(names.keys.map(entry => [`${entry.path}#${entry.name} ${entry.signature}`, 'written'])),
    migrations: await migrations(root),
  };
}

/** 将 JSON 数据渲染为一条记录的形状 */
function rendered(shape) {
  if (typeof shape === 'string') return shape;
  if ('const' in shape) return JSON.stringify(shape.const);
  if (shape.model) return shape.model;
  if (shape.anyOf) return shape.anyOf.map(rendered).join(' | ');
  if (shape.array) return `${rendered(shape.array)}[]`;
  if (shape.record) return `{ [key]: ${rendered(shape.record)} }`;
  const members = Object.entries(shape.object).map(([name, member]) => `${name}${member.optional ? '?' : ''}: ${rendered(member.shape)}`);
  return `{ ${members.join('; ')} }`;
}

/** 按成员列出形状成员，如果它是一个对象，则允许通过名称来识别已更改的成员 */
function members(name, shape) {
  if (typeof shape === 'string' || !shape.object) return [[name, rendered(shape)]];
  const listed = Object.entries(shape.object).map(([member, declared]) =>
    [`${name}.${member}`, `${declared.optional ? 'optional ' : ''}${rendered(declared.shape)}`]);
  return listed.length ? listed : [[name, '{}']];
}

/** 描述了该包是如何发布的：其版本、隐私信息以及它输出的入口点 */
function packaging(manifest) {
  const exported = Object.entries(manifest.exports ?? {}).flatMap(([path, conditions]) =>
    Object.entries(conditions).map(([condition, target]) => [`export ${path} ${condition}`, JSON.stringify(target)]));
  return keyed([['version', String(manifest.version)], ['private', String(manifest.private === true)], ...exported]);
}

/** 列出该包从主要构建中导出的入口点的声明文件 */
function entryPoints(manifest) {
  const targets = Object.values(manifest.exports ?? {}).flatMap(conditions => Object.values(conditions).map(target => target?.types));
  return targets.filter(Boolean).map(target => target.replace(/^\.\/dist\//, ''));
}

/** 收集 TypeScript SDK 提供的信息：打包、声明、操作、响应格式和失败代码 */
export async function collectSDK(root) {
  const manifest = await json(root, 'package.json');
  const shapes = await json(root, 'api-shapes.json');
  const operations = Object.entries(await json(root, 'api-routes.json'));
  return {
    package: packaging(manifest),
    declarations: publicDeclarations(root, entryPoints(manifest)),
    operations: keyed(operations.map(([name, route]) => [name, `${route.method} ${route.path}`])),
    responses: keyed(Object.entries(shapes.responses).flatMap(([name, shape]) => members(name, shape))),
    models: keyed(Object.entries(shapes.models).flatMap(([name, shape]) => members(name, shape))),
    errors: await failures(root, 'api-error-codes.json'),
  };
}

/** 收集 Go SDK 所公开的内容：包括其模块要求和公共声明 */
export async function collectGoSDK(root) {
  const moduleFile = await readFile(resolve(root, 'go.mod'), 'utf8');
  const declared = inventory(root, '--public');
  return {
    module: keyed([['path', moduleFile.match(/^module\s+(\S+)/m)?.[1] ?? ''], ['go', moduleFile.match(/^go\s+(\S+)/m)?.[1] ?? '']]),
    declarations: keyed(declared.map(entry => [`${entry.path}#${entry.name}`, flat(entry.signature)])),
  };
}

/** 将每个独立版本控制的仓库映射到其表面收集器 */
export const collectors = { 'cerunite-core': collectCore, 'cerunite-sdk-ts': collectSDK, 'cerunite-sdk-go': collectGoSDK };
