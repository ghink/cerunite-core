import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { posix } from 'node:path';

let platforms;

/** 保留由平台特定文件名所携带的隐含的 Go 构建约束 */
function platformSuffix(stem) {
  const parts = stem.split('_');
  if (parts.length < 2) return '';
  if (!platforms) {
    const targets = execFileSync('go', ['tool', 'dist', 'list'], { encoding: 'utf8' }).trim().split(/\s+/);
    platforms = new Set(targets.flatMap(target => [target, ...target.split('/')]));
  }
  const last = parts.at(-1);
  if (parts.length > 2 && platforms.has(`${parts.at(-2)}/${last}`)) return `[${parts.at(-2)}/${last}]`;
  return platforms.has(last) ? `[${last}]` : '';
}

/** 通过包、构建目标、接收者和名称来识别 Go 声明 */
function declarationKey(category, key) {
  const split = key.indexOf('.go#');
  if (category !== 'declarations' || split < 0) return key;
  const file = key.slice(0, split);
  return `${posix.dirname(file)}${platformSuffix(posix.basename(file))}#${key.slice(split + 4)}`;
}

/** 合并同一包、构建目标和名称下的声明，忽略普通文件重命名 */
function comparisonEntries(category, entries = {}) {
  if (category !== 'declarations') return entries;
  const grouped = new Map();
  for (const [path, signature] of Object.entries(entries)) {
    const key = declarationKey(category, path);
    if (!grouped.has(key)) grouped.set(key, []);
    grouped.get(key).push(signature);
  }
  return Object.fromEntries([...grouped].map(([key, signatures]) => [key, signatures.sort().join('\n')]));
}

/** 按类别排序，然后再按相关项目排序 */
function ordered(changes) {
  return changes.sort((left, right) => left.category.localeCompare(right.category) || left.key.localeCompare(right.key));
}

/** 将公共接口按类别排序并计算摘要，键的插入顺序不影响结果 */
export function fingerprint(surface) {
  const summary = {};
  for (const category of Object.keys(surface).sort()) {
    const entries = comparisonEntries(category, surface[category]);
    const pairs = Object.keys(entries).sort().map(key => [key, entries[key]]);
    const sha256 = createHash('sha256').update(JSON.stringify(pairs)).digest('hex');
    summary[category] = { entries: pairs.length, sha256 };
  }
  return summary;
}

/** 按类别列出两个版本公共接口的新增、删除和修改 */
export function compare(before, after) {
  const changes = [];

  for (const category of new Set([...Object.keys(before), ...Object.keys(after)])) {
    const earlier = comparisonEntries(category, before[category]);
    const later = comparisonEntries(category, after[category]);

    for (const key of new Set([...Object.keys(earlier), ...Object.keys(later)])) {
      const previous = earlier[key];
      const current = later[key];
      if (!Object.hasOwn(later, key)) changes.push({ category, key, change: 'removed', before: previous });
      else if (!Object.hasOwn(earlier, key)) changes.push({ category, key, change: 'added', after: current });
      else if (previous !== current) changes.push({ category, key, change: 'changed', before: previous, after: current });
    }
  }

  return ordered(changes);
}

/** 将删除和修改标为需要在发布说明中列出的不兼容变更 */
export function breaking(change) {
  return change.change !== 'added';
}

/** 缩短报告中一行长的值 */
function brief(value) {
  return value.length > 140 ? `${value.slice(0, 137)}...` : value;
}

/** 显示两个值，这两个值来自它们开始不同的那个时间点之前不久 */
function contrast(before, after) {
  let shared = 0;
  while (shared < before.length && before[shared] === after[shared]) shared++;
  const start = Math.max(0, shared - 24);
  const lead = start > 0 ? '...' : '';
  return `${lead}${brief(before.slice(start))} -> ${lead}${brief(after.slice(start))}`;
}

/** 描述了一条更改，标记该更改是否可能导致消费者崩溃 */
export function describe(change) {
  const mark = breaking(change) ? 'breaking' : 'addition';
  const head = `  ${mark}  ${change.category}  ${change.change}  ${change.key}`;
  if (change.change === 'removed') return head;
  if (change.change === 'added' || change.before === undefined) return `${head}: ${brief(change.after)}`;
  return `${head}: ${contrast(change.before, change.after)}`;
}
