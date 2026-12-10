import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { sourceFiles } from './source-standards.mjs';
import { commentRules } from './comment-rules.mjs';
import { spellCheckDocument } from 'cspell-lib';

/** 在字面量内外以及 SQL 语句主体中收集 SQL 注释 */
export function sqlComments(source) {
  const comments = [];
  /** 扫描一个 SQL 源范围，但不解释其中的字面内容 */
  function scan(start, end) {
    let index = start;
    while (index < end) {
      const first = source[index], next = source[index + 1];
      if (first === "'" || first === '"') {
        const quote = first;
        const escapes = quote === "'" && /(?:^|[^A-Za-z0-9_])(?:E|U&)$/i.test(source.slice(start, index));
        index++;
        while (index < end) {
          if (escapes && source[index] === '\\') index += 2;
          else if (source[index] !== quote) index++;
          else if (source[index + 1] === quote) index += 2;
          else { index++; break; }
        }
      } else if (first === '-' && next === '-') {
        const pos = index;
        while (index < end && source[index] !== '\n') index++;
        comments.push({ pos, end: index, text: source.slice(pos + 2, index) });

      } else if (first === '/' && next === '*') {
        const pos = index;
        let depth = 1;
        index += 2;
        while (index < end && depth) {
          if (source.startsWith('/*', index)) { depth++; index += 2; }
          else if (source.startsWith('*/', index)) { depth--; index += 2; }
          else index++;
        }
        comments.push({ pos, end: index, text: source.slice(pos + 2, index - 2) });
      } else if (first === '$') {
        const tag = source.slice(index, end).match(/^\$(?:[A-Za-z_]\w*)?\$/)?.[0];
        const close = tag ? source.indexOf(tag, index + tag.length) : -1;
        if (tag && close >= 0 && close < end) {
          if (/\b(?:AS|DO)\s*$/i.test(source.slice(start, index))) scan(index + tag.length, close);
          index = close + tag.length;
        } else index++;
      } else index++;
    }
  }
  scan(0, source.length);
  return comments.sort((a, b) => a.pos - b.pos);
}

/** 在保留源代码位置的同时，对 SQL 语句和字面数据进行掩蔽 */
export function sqlCommentText(source) {
  const characters = source.replace(/[^\r\n]/g, ' ').split('');
  for (const comment of sqlComments(source)) {
    for (let index = comment.pos; index < comment.end; index++) characters[index] = source[index];
  }
  return characters.join('');
}

/** 检查 SQL 注释中的标点符号、语言以及配置的英式拼写 */
export async function inspectSQL(path, source, settings) {
  const findings = [];
  for (const comment of sqlComments(source)) {
    const line = source.slice(0, comment.pos).split('\n').length;
    for (const rule of commentRules(comment.text)) findings.push({ path, line, rule });
  }
  for (const [index, line] of source.split('\n').entries()) {
    if ([...line].length > 160) findings.push({ path, line: index + 1, rule: 'line-length' });
  }
  const result = await spellCheckDocument(
    { uri: pathToFileURL(resolve(path)).href, text: sqlCommentText(source), languageId: 'plaintext' },
    { noConfigSearch: true, forceCheck: true },
    settings,
  );
  if (result.errors?.length || result.configErrors?.length || result.dictionaryErrors?.size) findings.push({ path, line: 1, rule: 'spelling-configuration' });
  for (const issue of result.issues) {
    const line = source.slice(0, issue.offset).split('\n').length;
    findings.push({ path, line, rule: 'comment-spelling', word: issue.text });
  }
  return findings;
}

/** 检查所选产品或工作区源代码根中的 SQL 注释 */
async function main() {
  const args = process.argv.slice(2);
  const config = args.find(value => value.startsWith('--config='))?.slice('--config='.length) ?? 'cspell.json';
  const roots = args.filter(value => !value.startsWith('--config='));
  const settings = JSON.parse(await readFile(config, 'utf8'));
  const findings = [];
  for (const root of roots.length ? roots : ['.']) {
    for (const path of await sourceFiles(root, /\.sql$/)) findings.push(...await inspectSQL(path, await readFile(path, 'utf8'), settings));
  }
  for (const finding of findings) console.error(`${finding.path}:${finding.line}: ${finding.rule} ${finding.word ?? ''}`);
  console.log(`SQL comment standards: ${findings.length} findings`);
  if (findings.length) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
