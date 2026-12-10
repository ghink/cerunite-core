import { posix, relative, resolve } from 'node:path';
import ts from 'typescript';

/** 从源代码生成 TypeScript 包的导出文件，但不进行编写 */
export function emitDeclarations(root) {
  const configuration = ts.readConfigFile(resolve(root, 'tsconfig.json'), ts.sys.readFile);
  const parsed = ts.parseJsonConfigFileContent(configuration.config, ts.sys, root);
  const options = { ...parsed.options, declaration: true, emitDeclarationOnly: true, noEmit: false };
  const program = ts.createProgram(parsed.fileNames, options);
  const files = {};

  program.emit(undefined, (name, text) => {
    if (name.endsWith('.d.ts')) files[relative(options.outDir, name).replaceAll('\\', '/')] = text;
  }, undefined, true);
  return files;
}

/** 列出通过相对导入和导出，包的输入点所触及的声明文件 */
export function reachable(files, entries) {
  const pending = [...entries];
  const found = new Set();

  while (pending.length) {
    const name = pending.shift();
    if (found.has(name) || !Object.hasOwn(files, name)) continue;
    found.add(name);

    for (const match of files[name].matchAll(/(?:from\s*|import\s*\(\s*|import\s*)["'](\.[^"']+)["']/g)) {
      pending.push(posix.join(posix.dirname(name), match[1].replace(/\.js$/, '.d.ts')));
    }
  }

  return [...found].sort();
}

/** 声明文件中声明的内容，或者声明为无内容的语句则无需声明 */
function labels(statement, text) {
  if (ts.isImportDeclaration(statement)) return [];
  if (ts.isVariableStatement(statement)) return statement.declarationList.declarations.map(item => item.name.getText());
  if (ts.isExportDeclaration(statement)) return [`export from ${statement.moduleSpecifier?.getText() ?? 'this module'}`];
  if (ts.isExportAssignment(statement)) return ['export default'];
  return [statement.name?.getText() ?? text.slice(0, 60)];
}

/** 按名称列出一个声明文件的声明，每个声明的内容不包含注释和布局 */
export function namedDeclarations(name, source) {
  const file = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true);
  const entries = {};

  for (const statement of file.statements) {
    const text = statement.getText(file).replace(/\/\*[\s\S]*?\*\//g, '').replace(/\s+/g, ' ').trim();

    for (const label of labels(statement, text)) {
      // 给同名重载按出现顺序编号，首个声明保留原名
      let key = `${name}#${label}`;
      for (let count = 2; Object.hasOwn(entries, key); count++) key = `${name}#${label} (${count})`;
      entries[key] = text;
    }
  }

  return entries;
}

/** 列出该包通过其入口点暴露的所有声明，这些声明来自其源代码 */
export function publicDeclarations(root, entries) {
  const files = emitDeclarations(root);
  const declared = {};
  for (const name of reachable(files, entries)) Object.assign(declared, namedDeclarations(name, files[name]));
  return declared;
}
