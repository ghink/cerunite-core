import { readFile } from 'node:fs/promises';
import { basename, dirname, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Parser } from 'yaml';
import { spellCheckDocument } from 'cspell-lib';
import { sourceFiles } from './source-standards.mjs';
import { bodyRules, commentRules, functionalDescription } from './comment-rules.mjs';

const extensions = new RegExp(
  String.raw`(?:\.(?:ya?ml|sh|py)$|(?:^|[/\\])(?:Dockerfile|Caddyfile)(?:\.[^/\\]+)?$` +
  String.raw`|(?:^|[/\\])(?:Makefile|package\.json|\.env\.example|\.gitignore|\.dockerignore|\.npmrc)$)`,
);

/** 列出在生成的锁和通知之外的维护配置和部署源 */
export async function infrastructureFiles(root) {
  return (await sourceFiles(root, extensions)).filter(path => basename(path) !== 'pnpm-lock.yaml'
    && !/^(?:LICENSE|LICENCE|COPYING|NOTICE|THIRD_PARTY_NOTICES)(?:\.|$)/i.test(basename(path)));
}

/** 从语法标记中收集 YAML 注释，同时保留标量数据 */
export function yamlComments(source) {
  const comments = [];
  /** 从每个嵌套语法容器中收集注释令牌 */
  function visit(value) {
    if (!value || typeof value !== 'object') return;
    if (value.type === 'comment') comments.push({ pos: value.offset, end: value.offset + value.source.length, text: value.source.slice(1) });
    else for (const nested of Object.values(value)) if (typeof nested === 'object') {
      if (Array.isArray(nested)) nested.forEach(visit);
      else visit(nested);
    }
  }
  for (const token of new Parser().parse(source)) visit(token);
  return comments.sort((a, b) => a.pos - b.pos);
}

/** 跳过字面 heredoc 主体，返回下一个 shell 源偏移量 */
function heredocEnd(source, index, documents) {
  for (const document of documents.splice(0)) {
    let found = false;
    while (index < source.length) {
      const end = source.indexOf('\n', index);
      const limit = end < 0 ? source.length : end;
      const line = source.slice(index, limit).replace(/\r$/, '');
      index = Math.min(source.length, limit + 1);
      if ((document.strip ? line.replace(/^\t+/, '') : line) === document.word) { found = true; break; }
    }
    if (!found) throw new Error('unterminated shell heredoc');
  }
  return index;
}

/** 读取并移除来自一个 shell 或 Docker heredoc 分隔符的引用内容 */
function heredocDelimiter(source, start) {
  if (!source.startsWith('<<', start) || source[start - 1] === '<' || source[start + 2] === '<') return;
  let index = start + 2, quote = '', word = '';
  const strip = source[index] === '-';
  if (strip) index++;
  while (/[ \t]/.test(source[index] ?? '')) index++;
  while (index < source.length) {
    const character = source[index];
    if (!quote && /[\s;|&<>()]/.test(character)) break;
    if (character === '\\' && quote !== "'") { word += source[index + 1] ?? ''; index += 2; continue; }
    if (quote && character === quote) quote = '';
    else if (!quote && (character === "'" || character === '"')) quote = character;
    else word += character;
    index++;
  }
  if (quote || !word) throw new Error('invalid heredoc delimiter');
  return { word, strip, end: index };
}

/** 提取 shell 注释或命令源代码，同时保留原始偏移量 */
export function shellComments(source, codeOnly = false) {
  const state = {
    source, code: source.split(''), index: 0,
    comments: [], documents: [], frames: [{ mode: 'command', end: '', depth: 0 }],
  };
  while (state.index < source.length) scanShellStep(state);
  if (state.frames.length !== 1 || state.documents.length) throw new Error('unterminated shell literal');
  return codeOnly ? state.code.join('') : state.comments;
}

/** 推进一个 shell 令牌，并遮蔽原始偏移位置的字面内容 */
function scanShellStep(state) {
  const frame = state.frames.at(-1), character = state.source[state.index];
  const start = state.index, literal = shellLiteral(state, frame, character);
  try {
    if (shellQuotedStep(state, frame, character)) return;
    if (shellExpansionStep(state, frame, character)) return;
    if (shellEnclosureStep(state, frame, character)) return;
    shellCommandStep(state, character);
  } finally {
    if (literal) for (let position = start; position < state.index; position++) {
      if (!/[\r\n]/.test(state.code[position])) state.code[position] = ' ';
    }
  }
}

/** 标识在 shell 声明检查中排除的字面范围 */
function shellLiteral(state, frame, character) {
  const { source, index } = state;
  return frame.mode !== 'command' || /[\\\"']/.test(character) || source.startsWith('${', index)
    || source.startsWith('<<', index) || shellCommentStart(source, index, character)
    || character === '\n' && state.documents.length > 0;
}

/** 处理单引号内的内容，并转义 shell 字符 */
function shellQuotedStep(state, frame, character) {
  if (frame.mode === 'single' || frame.mode === 'ansi') {
    if (frame.mode === 'ansi' && character === '\\') state.index += 2;
    else {
      if (character === "'") state.frames.pop();
      state.index++;
    }
    return true;
  }
  if (character !== '\\') return false;
  state.index += 2;
  return true;
}

/** 在包含引号的环境中输入替换项和算术表达式 */
function shellExpansionStep(state, frame, character) {
  const { source, index, frames } = state;
  if (source.startsWith('$((', index) || frame.mode === 'command' && source.startsWith('((', index)) {
    frames.push({ mode: 'arithmetic', depth: 2 });
    state.index += source[index] === '$' ? 3 : 2;
    return true;
  }
  if (source.startsWith('$(', index)) {
    frames.push({ mode: 'command', end: ')', depth: 1 });
    state.index += 2;
    return true;
  }
  if (source.startsWith('${', index)) {
    frames.push({ mode: 'parameter' });
    state.index += 2;
    return true;
  }

  if (character === '`') {
    if (frame.end === '`') frames.pop();
    else frames.push({ mode: 'command', end: '`', depth: 0 });
    state.index++;
    return true;
  }
  if (frame.mode === 'double') {
    if (character === '"') frames.pop();
    state.index++;
    return true;
  }
  if (character !== "'" && character !== '"') return false;
  frames.push({ mode: character === "'" ? source[index - 1] === '$' ? 'ansi' : 'single' : 'double' });
  state.index++;
  return true;
}

/** 在参数花括号和算术或替换括号之间保持平衡 */
function shellEnclosureStep(state, frame, character) {
  if (frame.mode === 'parameter' || frame.mode === 'arithmetic') {
    if (frame.mode === 'parameter' && character === '}') state.frames.pop();
    if (frame.mode === 'arithmetic' && (character === '(' || character === ')')) {
      frame.depth += character === '(' ? 1 : -1;
      if (!frame.depth) state.frames.pop();
    }
    state.index++;
    return true;
  }

  if (frame.end !== ')' || character !== '(' && character !== ')') return false;
  frame.depth += character === '(' ? 1 : -1;
  if (!frame.depth) state.frames.pop();
  state.index++;
  return true;
}

/** 识别 shell 单词之外的注释标记 */
function shellCommentStart(source, index, character) {
  return character === '#' && (index === 0 || /[\s;&|()]/.test(source[index - 1]));
}

/** 收集命令注释并处理待处理的 heredoc 数据 */
function shellCommandStep(state, character) {
  const { source, index, documents } = state;
  if (shellCommentStart(source, index, character)) {
    const end = source.indexOf('\n', index), limit = end < 0 ? source.length : end;
    if (index !== 0 || !source.startsWith('#!')) {
      state.comments.push({ pos: index, end: limit, text: source.slice(index + 1, limit) });
    }
    state.index = limit;
    return;
  }

  const delimiter = heredocDelimiter(source, index);
  if (delimiter) {
    documents.push(delimiter);
    state.index = delimiter.end;
    return;
  }
  state.index = character === '\n' && documents.length ? heredocEnd(source, index + 1, documents) : index + 1;
}

/** 收集 Dockerfile 注释，同时保留解析器指令和 heredoc 数据 */
export function dockerComments(source) {
  const comments = [], documents = [];
  let index = 0, directives = true, instruction = '', escape = '\\';
  for (const line of source.split(/(?<=\n)/)) {
    const body = line.replace(/\r?\n$/, '');
    if (documents.length) {
      const document = documents[0];
      if ((document.strip ? body.replace(/^\t+/, '') : body) === document.word) documents.shift();
    } else if (/^\s*#/.test(body)) {
      const start = body.indexOf('#');
      const directive = directives && /^#\s*(syntax|escape|check)\s*=\s*(.*?)\s*$/i.exec(body.slice(start));
      if (directive) {
        if (directive[1].toLowerCase() === 'escape' && /^[\\`]$/.test(directive[2])) escape = directive[2];
      } else {
        comments.push({ pos: index + start, end: index + body.length, text: body.slice(start + 1) });
        directives = false;
      }

    } else {
      directives = false;
      const continued = dockerContinuation(body, escape);
      instruction += `${continued ? body.slice(0, -1) : body}\n`;
      if (!continued) {
        if (/^\s*(?:RUN|COPY|ADD)\b/i.test(instruction)) documents.push(...shellHeredocs(instruction));
        instruction = '';
      }
    }
    index += line.length;
  }
  if (documents.length) throw new Error('unterminated docker heredoc');
  return comments;
}

/** 使用当前解析器转义符识别未转义的 Dockerfile 行续接 */
function dockerContinuation(line, escape) {
  let count = 0;
  for (let index = line.length - 1; index >= 0 && line[index] === escape; index--) count++;
  return count % 2 === 1;
}

/** 提取 Docker 的 heredoc 分隔符，用于 JSON 外部和引号的指令值中 */
function shellHeredocs(source) {
  const documents = [];
  let quote = '';
  for (let index = 0; index < source.length; index++) {
    const character = source[index];
    if (character === '\\') { index++; continue; }
    if (quote) { if (character === quote) quote = ''; continue; }
    if (character === "'" || character === '"') { quote = character; continue; }
    const delimiter = heredocDelimiter(source, index);
    if (delimiter) {
      documents.push(delimiter); index = delimiter.end - 1;
    }
  }
  return documents;
}

/** 通过标准库提取 Python 令牌注释和声明文档字符串 */
function pythonAnalysis(source) {
  const helper = resolve(dirname(fileURLToPath(import.meta.url)), 'python-comments.py');
  const result = spawnSync('python3', [helper], { input: source, encoding: 'utf8', timeout: 10000, maxBuffer: 8 * 1024 * 1024 });
  if (result.error || result.status !== 0) throw new Error('python comment extraction failed');
  return JSON.parse(result.stdout);
}

/** 在保留基础设施检查声明分析的同时，返回 Python 注释 */
export function pythonComments(source) {
  return pythonAnalysis(source).comments;
}

/** 检查 Python 描述、函数职责和模块功能 */
function pythonFindings(path, source, analysis) {
  const lines = source.split('\n'), findings = [];
  for (const declaration of analysis.declarations) {
    const location = { path, line: declaration.line, name: declaration.name };
    if (!functionalDescription(declaration.description)) findings.push({ ...location, rule: 'declaration-comment' });
    if (!declaration.function) continue;
    for (const rule of bodyRules(lines.slice(declaration.line - 1, declaration.end), /(?:^|\/)test_[^/]+\.py$/.test(path))) {
      findings.push({ ...location, rule });
    }
  }
  if (analysis.top_level_lines > 200) findings.push({ path, line: 1, rule: 'module-responsibility-size' });
  return findings;
}

/** 检查 shell 函数描述以及引号和 heredocs 之外的主体内容限制 */
function shellFindings(path, source) {
  const code = shellComments(source, true), lines = source.split('\n'), findings = [];
  const occupied = new Set();
  const declarations = /^[ \t]*(?:function\s+([A-Za-z_]\w*)\s*(?:\(\s*\))?|([A-Za-z_]\w*)\s*\(\s*\))\s*\{/gm;
  for (const match of code.matchAll(declarations)) {
    const opening = match.index + match[0].lastIndexOf('{');
    let depth = 1, end = opening + 1;
    while (end < code.length && depth) {
      if (code[end] === '{') depth++;
      else if (code[end] === '}') depth--;
      end++;
    }

    const line = code.slice(0, match.index).split('\n').length;
    const last = code.slice(0, end).split('\n').length;
    const location = { path, line, name: match[1] || match[2] };
    const description = lines.slice(0, line - 1).findLast(value => value.trim()) ?? '';
    if (!/^\s*#/.test(description) || !functionalDescription(description)) findings.push({ ...location, rule: 'declaration-comment' });
    for (const rule of bodyRules(lines.slice(line - 1, last), /\.test\.sh$/.test(path))) findings.push({ ...location, rule });
    for (let index = line - 1; index < last; index++) occupied.add(index);
  }

  const work = code.split('\n').filter((line, index) => line.trim() && !occupied.has(index));
  if (work.length > 200) findings.push({ path, line: 1, rule: 'module-responsibility-size' });
  return findings;
}

/** 选择一个注释解析器用于一个维护中的基础设施源文件 */
export function infrastructureComments(path, source) {
  if (/\.ya?ml$/.test(path)) return yamlComments(source);
  if (/\.py$/.test(path)) return pythonComments(source);
  if (/\.sh$/.test(path)) return shellComments(source);
  if (/^Dockerfile(?:\.|$)/.test(basename(path))) return dockerComments(source);
  return lineComments(source);
}

/** 查找全行注释，但不将值或构建配方视为散文 */
function lineComments(source) {
  return [...source.matchAll(/^[ \t]*#([^\r\n]*)/gm)].map(match => ({
    pos: match.index + match[0].indexOf('#'),
    end: match.index + match[0].length,
    text: match[1],
  }));
}

/** 在保留源代码注释位置的同时，对可执行文件和字面数据进行掩码处理 */
function commentText(source, comments) {
  const text = source.replace(/[^\r\n]/g, ' ').split('');
  for (const comment of comments) {
    for (let index = comment.pos; index < comment.end; index++) text[index] = source[index];
  }
  return text.join('');
}

/** 检查基础设施的注释，确保语言、标点符号和英式拼写正确 */
export async function inspectInfrastructure(path, source, settings) {
  if (basename(path) === 'package.json') return packageAttribution(path, source);
  let comments;
  const findings = [];
  try {
    if (/\.py$/.test(path)) {
      const analysis = pythonAnalysis(source);
      comments = analysis.comments;
      findings.push(...pythonFindings(path, source, analysis));
    } else {
      comments = infrastructureComments(path, source);
      if (/\.sh$/.test(path)) findings.push(...shellFindings(path, source));
    }
  } catch { return [{ path, line: 1, rule: 'comment-parser' }]; }

  for (const comment of comments) {
    if (/\.ya?ml$/.test(path) && /^\s*[a-z_][a-z0-9_]*:(?:\s*(?:"[^"]*"|'[^']*'|\d+|true|false|null))?\s*$/.test(comment.text)) continue;
    const line = source.slice(0, comment.pos).split('\n').length;
    for (const rule of commentRules(comment.text)) findings.push({ path, line, rule });
  }
  for (const [index, line] of source.split('\n').entries()) {
    if ([...line].length > 160) findings.push({ path, line: index + 1, rule: 'line-length' });
  }

  const result = await spellCheckDocument(
    { uri: pathToFileURL(resolve(path)).href, text: commentText(source, comments), languageId: 'plaintext' },
    { noConfigSearch: true, forceCheck: true }, settings,
  );
  if (result.errors?.length || result.configErrors?.length || result.dictionaryErrors?.size) findings.push({ path, line: 1, rule: 'spelling-configuration' });
  for (const issue of result.issues) {
    findings.push({ path, line: source.slice(0, issue.offset).split('\n').length, rule: 'comment-spelling', word: issue.text });
  }
  return findings;
}

/** 拒绝第一方包清单中的作者元数据 */
function packageAttribution(path, source) {
  try {
    const manifest = JSON.parse(source);
    return ['author', 'authors', 'contributors', 'maintainers'].filter(key => Object.hasOwn(manifest, key)).map(name => ({
      path, line: 1, rule: 'package-attribution', word: name,
    }));
  } catch {
    return [{ path, line: 1, rule: 'package-parser' }];
  }
}

/** 检查所选根节点中的配置和部署源 */
async function main() {
  const args = process.argv.slice(2);
  const config = args.find(value => value.startsWith('--config='))?.slice('--config='.length) ?? 'cspell.json';
  const roots = args.filter(value => !value.startsWith('--config='));
  const settings = JSON.parse(await readFile(config, 'utf8'));
  const findings = [];
  for (const root of roots.length ? roots : ['.']) {
    for (const path of await infrastructureFiles(root)) findings.push(...await inspectInfrastructure(path, await readFile(path, 'utf8'), settings));
  }
  for (const finding of findings) console.error(`${finding.path}:${finding.line}: ${finding.rule} ${finding.word ?? ''}`);
  console.log(`Infrastructure comment standards: ${findings.length} findings`);
  if (findings.length) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
