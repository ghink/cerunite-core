import { readdir, readFile } from 'node:fs/promises';
import { resolve, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { bodyRules, commentRules, functionalDescription } from './comment-rules.mjs';
const excluded = new Set([
  'node_modules', 'dist', '.cache', '.local', '.nuxt', '.output', '__pycache__', '.git', '.idea', '.standards',
]);

/** 在保留原始行号和字符偏移的情况下屏蔽源文本 */
function mask(text) {
  return text.replace(/[^\r\n]/g, ' ');
}

/** 列出具有选定扩展名的第一方源文件 */
export async function sourceFiles(directory, extensions = /\.(?:[cm]?[jt]s|vue|css|html)$/) {
  const paths = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    if (excluded.has(entry.name)) continue;
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) paths.push(...await sourceFiles(path, extensions));
    else if (extensions.test(path)) paths.push(path);
  }
  return paths.sort();
}

/** 在保留脚本源偏移的同时，屏蔽 Vue 模板和样式内容 */
export function scriptSource(path, source) {
  if (path.endsWith('.css')) return mask(source);
  if (!/\.(?:vue|html)$/.test(path)) return source;
  const result = mask(source).split('');
  for (const match of source.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script\s*>/g)) {
    const start = match.index + match[0].indexOf('>') + 1;
    for (let index = 0; index < match[1].length; index++) result[start + index] = match[1][index];
  }
  return result.join('');
}

/** 收集脚本注释，包括空块内的注释 */
function scriptComments(source, file) {
  const characters = source.split('');
  /** 在扫描源注释令牌之前，对字面内容进行掩码处理 */
  function visit(node) {
    if (ts.isStringLiteralLike(node) || ts.isRegularExpressionLiteral(node)
      || node.kind >= ts.SyntaxKind.TemplateHead && node.kind <= ts.SyntaxKind.TemplateTail) {
      const start = node.getStart(file);
      const blank = mask(source.slice(start, node.end));
      for (let index = 0; index < blank.length; index++) characters[start + index] = blank[index];
    }
    ts.forEachChild(node, visit);
  }
  visit(file);
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, false, ts.LanguageVariant.Standard, characters.join(''));
  const comments = [];
  for (let token = scanner.scan(); token !== ts.SyntaxKind.EndOfFileToken; token = scanner.scan()) {
    if (token === ts.SyntaxKind.SingleLineCommentTrivia || token === ts.SyntaxKind.MultiLineCommentTrivia) {
      comments.push({ pos: scanner.getTokenPos(), end: scanner.getTextPos() });
    }
  }
  return comments;
}

/** 收集脚本和样式块之外的 Vue HTML 注释 */
function templateComments(path, source) {
  if (!/\.(?:vue|html)$/.test(path)) return [];
  const template = source.replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1\s*>/g, mask);
  return [...template.matchAll(/<!--[\s\S]*?-->/g)].map(match => ({ pos: match.index, end: match.index + match[0].length }));
}

/** 标识共享前端和 SDK 错误边界之外的文本错误 */
function localInterfaceError(path, node, project) {
  const normalised = path.replaceAll('\\', '/');
  const frontend = project === 'cerunite-experience' || /(?:^|\/)cerunite-experience\//.test(normalised);
  const sdk = project === 'cerunite-sdk-ts' || /(?:^|\/)cerunite-sdk-ts\//.test(normalised);
  if ((!frontend && !sdk) || /(?:^|\/)tests?\//.test(normalised)
    || /\.test\.[cm]?[jt]s$/.test(normalised) || normalised.endsWith('/composables/useInterfaceErrors.ts')
    || sdk && /\/(?:api-)?errors\.ts$/.test(normalised)) return false;
  if (ts.isThrowStatement(node) && textualFailure(node.expression)) return true;
  if (ts.isClassDeclaration(node) && node.heritageClauses?.some(clause => clause.types.some(type =>
    /^(?:Error|TypeError|RangeError)$/.test(type.expression.getText()),
  ))) return true;
  if (!ts.isNewExpression(node) && !ts.isCallExpression(node)) return false;
  if (node.expression.getText() === 'Promise.reject' && node.arguments?.some(textualFailure)) return true;
  const constructor = node.expression;
  const name = ts.isIdentifier(constructor) ? constructor.text : ts.isPropertyAccessExpression(constructor)
    && ts.isIdentifier(constructor.expression) && constructor.expression.text === 'globalThis' ? constructor.name.text : '';
  return /^(?:Error|TypeError|RangeError|SyntaxError|URIError|ReferenceError|EvalError|AggregateError)$/.test(name)
    || frontend && /^(?:ApiError|InterfaceError)$/.test(name)
    || sdk && /^(?:SdkFault|ApiFault)$/.test(name);
}

/** 标识绕过共享错误边界的文本或对象故障 */
function textualFailure(node) {
  return node && (ts.isStringLiteralLike(node) || ts.isTemplateExpression(node) || ts.isObjectLiteralExpression(node)
    || ts.isNumericLiteral(node) || [ts.SyntaxKind.TrueKeyword, ts.SyntaxKind.FalseKeyword, ts.SyntaxKind.NullKeyword].includes(node.kind));
}

/** 收集引号外的 CSS 块注释 */
function blockComments(source, offset = 0) {
  const comments = [];
  let quote = '';
  for (let index = 0; index < source.length; index++) {
    const character = source[index];
    if (character === '\\') { index++; continue; }
    if (quote) { if (character === quote) quote = ''; continue; }
    if (character === '"' || character === "'") { quote = character; continue; }
    if (!source.startsWith('/*', index)) continue;
    const close = source.indexOf('*/', index + 2);
    const end = close < 0 ? source.length : close + 2;
    comments.push({ pos: offset + index, end: offset + end });
    index = end - 1;
  }
  return comments;
}

/** 独立于脚本解析收集样式表和嵌入的样式注释 */
function styleComments(path, source) {
  if (path.endsWith('.css')) return blockComments(source);
  if (!/\.(?:vue|html)$/.test(path)) return [];
  return [...source.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/g)].flatMap(match =>
    blockComments(match[1], match.index + match[0].indexOf('>') + 1));
}

/** 选择拥有函数的文档的声明 */
function documentedDeclaration(node) {
  if (ts.isVariableDeclaration(node)) return node.parent.parent;
  if ((ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
    (ts.isVariableDeclaration(node.parent) || ts.isPropertyAssignment(node.parent) || ts.isPropertyDeclaration(node.parent))) {
    return documentedDeclaration(node.parent);
  }
  return node;
}

/** 读取声明前的功能描述 */
function documented(node, source) {
  const declaration = documentedDeclaration(node);
  return (ts.getLeadingCommentRanges(source, declaration.pos) ?? [])
    .some(range => functionalDescription(source.slice(range.pos, range.end)));
}

/** 标识已命名的函数、分配的操作以及记录的默认导出内容 */
function namedFunction(node) {
  return ts.isFunctionLike(node) && (node.name || ts.isConstructorDeclaration(node)
    || ts.isFunctionDeclaration(node) && node.modifiers?.some(value => value.kind === ts.SyntaxKind.DefaultKeyword)
    || (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
      (ts.isVariableDeclaration(node.parent) || ts.isPropertyAssignment(node.parent) || ts.isPropertyDeclaration(node.parent)));
}

/** 标识公共声明和明确的 Vue 组件契约 */
function publicDeclaration(node) {
  if (ts.isExportAssignment(node)) return true;
  const declaration = documentedDeclaration(node);
  const exported = declaration.modifiers?.some(value => value.kind === ts.SyntaxKind.ExportKeyword);
  if (exported && (ts.isClassDeclaration(node) || ts.isInterfaceDeclaration(node) || ts.isTypeAliasDeclaration(node)
    || ts.isVariableDeclaration(node) || ts.isEnumDeclaration(node))) return true;
  if ((ts.isPropertySignature(node) || ts.isMethodSignature(node)) && ts.isInterfaceDeclaration(node.parent)) {
    return node.parent.modifiers?.some(value => value.kind === ts.SyntaxKind.ExportKeyword);
  }
  return ts.isCallExpression(node) && /^(?:defineProps|defineEmits|defineModel|defineExpose)$/.test(node.expression.getText());
}

/** 通过调用默认的包装函数，找到包含组件契约描述的语句 */
function contractStatement(node) {
  if (!ts.isCallExpression(node)) return node;
  let statement = node.parent;
  while (ts.isCallExpression(statement)) statement = statement.parent;
  return statement;
}

/** 提取函数行，同时排除独立文档化的嵌套声明 */
function responsibilityLines(node, file, source) {
  const start = file.getLineAndCharacterOfPosition(node.getStart(file)).line;
  const end = file.getLineAndCharacterOfPosition(node.end).line;
  const lines = source.split('\n').slice(start, end + 1);
  /** 对独立记录的本地声明进行掩蔽处理，同时不隐藏回调功能 */
  function visit(child) {
    if (child !== node && ts.isFunctionDeclaration(child) && child.name && documented(child, source)) {
      const first = file.getLineAndCharacterOfPosition(child.getStart(file)).line;
      const last = file.getLineAndCharacterOfPosition(child.end).line;
      for (let line = first + 1; line < last; line++) lines[line - start] = null;
    } else ts.forEachChild(child, visit);
  }
  visit(node);
  return lines.filter(line => line !== null);
}

/** 检查模块在导入、类型声明和函数声明之外也能工作 */
function inspectTopLevel(file, source, add) {
  const lines = new Set(), sourceLines = source.split('\n');
  for (const statement of file.statements) {
    if (ts.isImportDeclaration(statement) || ts.isExportDeclaration(statement) || ts.isFunctionDeclaration(statement)
      || ts.isClassDeclaration(statement) || ts.isInterfaceDeclaration(statement) || ts.isTypeAliasDeclaration(statement)
      || ts.isEnumDeclaration(statement)) continue;
    const start = file.getLineAndCharacterOfPosition(statement.getStart(file)).line;
    const end = file.getLineAndCharacterOfPosition(statement.end).line;
    for (let line = start; line <= end; line++) if (sourceLines[line]?.trim()) lines.add(line);
    /** 排除那些自身负责验证的函数体 */
    function visit(node) {
      if (ts.isFunctionLike(node) && node.body) {
        const first = file.getLineAndCharacterOfPosition(node.body.getStart(file)).line;
        const last = file.getLineAndCharacterOfPosition(node.end).line;
        for (let line = first + 1; line < last; line++) lines.delete(line);
      } else ts.forEachChild(node, visit);
    }
    visit(statement);
  }
  if (lines.size > 200) add(file, 'module-responsibility-size');
}

/** 检查声明描述，完整的注释以及有界的函数职责 */
export function inspectSource(path, raw, project = '') {
  const source = scriptSource(path, raw);
  const file = ts.createSourceFile(path, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const findings = [];
  const comments = [...scriptComments(source, file), ...templateComments(path, raw), ...styleComments(path, raw)];
  /** 在原始源代码行记录发现信息 */
  function add(node, rule, name = '') {
    findings.push({ path, line: file.getLineAndCharacterOfPosition(node.getStart(file)).line + 1, rule, name });
  }
  for (const diagnostic of file.parseDiagnostics) {
    findings.push({ path, line: file.getLineAndCharacterOfPosition(diagnostic.start ?? 0).line + 1, rule: 'source-parse', name: '' });
  }
  /** 检查语法声明和回调主体，不包括测试目录的豁免情况 */
  function visit(node) {
    if (localInterfaceError(path, node, project)) add(node, 'local-application-error');
    if (namedFunction(node) || publicDeclaration(node)) {
      if (!documented(contractStatement(node), source)) add(node, 'declaration-comment', node.name?.getText(file) ?? 'operation');
    }
    if (ts.isFunctionLike(node) && node.body) {
      const rules = bodyRules(responsibilityLines(node, file, source), /\.(?:test|spec)\.[cm]?[jt]s$/.test(path));
      for (const rule of rules) add(node, rule, node.name?.getText(file) ?? 'callback');
    }
    if (ts.isCatchClause(node) && node.block.statements.length === 0
      && !comments.some(comment => comment.pos > node.block.pos && comment.end < node.block.end)) add(node, 'empty-catch');
    ts.forEachChild(node, visit);
  }
  visit(file);
  inspectTopLevel(file, source, add);

  for (const comment of comments) {
    for (const rule of commentRules(raw.slice(comment.pos, comment.end))) {
      findings.push({ path, line: file.getLineAndCharacterOfPosition(comment.pos).line + 1, rule, name: '' });
    }
  }
  for (const [index, line] of raw.split('\n').entries()) {
    if ([...line].length > 160) findings.push({ path, line: index + 1, rule: 'line-length', name: '' });
  }
  return findings;
}

/** 执行请求的第一方源根源检查 */
async function main() {
  const args = process.argv.slice(2);
  const project = args.find(value => value.startsWith('--project='))?.slice('--project='.length) ?? '';
  const roots = args.filter(value => !value.startsWith('--project=') && value !== '--json');
  const findings = [];
  for (const root of roots.length ? roots : ['.']) {
    for (const path of await sourceFiles(root)) findings.push(...inspectSource(relative(process.cwd(), path), await readFile(path, 'utf8'), project));
  }
  if (args.includes('--json')) console.log(JSON.stringify(findings));
  else {
    for (const finding of findings) console.error(`${finding.path}:${finding.line}: ${finding.rule} ${finding.name}`);
    console.log(`JavaScript/TypeScript standards: ${findings.length} findings`);
  }
  if (findings.length) process.exitCode = 1;
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
