import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { inspectSource, sourceFiles } from './source-standards.mjs';

test('source discovery skips local editor metadata and retains maintained scripts', async t => {
  const directory = await mkdtemp(resolve(tmpdir(), 'cerunite-source-standards-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const localSettings = resolve(directory, '.idea');
  const scripts = ['work.cts', 'work.mts', 'work.ts'].map(name => resolve(directory, name));
  await mkdir(localSettings);
  await Promise.all([resolve(localSettings, 'custom.ts'), ...scripts].map(path => writeFile(path, '')));
  assert.deepEqual(await sourceFiles(directory), scripts);
});

test('source checks reject missing documentation and source-comment punctuation without treating Vue content as comments', () => {
  const source = [
    '<script setup lang="ts">', 'export function missing() {}', '/** 执行任务。 */', 'function punctuated() {}',
    '</script>', '<template><p>中文页面内容。</p></template>',
  ].join('\n');
  const findings = inspectSource('view.vue', source);
  assert.deepEqual(findings.map(item => item.rule).sort(), ['comment-full-stop', 'declaration-comment']);
});

test('responsibility size counts executable function work while allowing documented local operations in a factory', () => {
  const work = Array.from({length: 110}, () => 'value++;').join('\n');
  const findings = inspectSource('work.ts', `/** 更新数值 */\nfunction work() {\n${work}\n}`);
  assert.ok(findings.some(item => item.rule === 'function-responsibility-size'));
  const factory = [
    '/** 创建操作 */', 'function factory() {', '/** 返回数值 */', 'function value() { return 1 }',
    'return { value }', '}',
  ].join('\n');
  assert.deepEqual(inspectSource('factory.ts', factory), []);
});

test('detached comments inside empty catch blocks retain punctuation and language checks', () => {
  const findings = inspectSource('work.ts', 'try {} catch {\n // Ignores the error.\n}\n');
  assert.deepEqual(findings.map(item => [item.line, item.rule]), [[2, 'comment-full-stop'], [2, 'comment-language']]);
});

test('Vue template comments are checked independently of translated page content and both script blocks', () => {
  const source = [
    '<script>', '/** 读取数据 */', 'function first() {}', '</script>',
    '<script setup>', '/** 读取数据 */', 'function second() {}', '</script>',
    '<template>', '<!-- Displays a value. -->', '<p>中文页面内容。</p>', '<!-- 显示标签。 -->', '</template>',
  ].join('\n');
  assert.deepEqual(inspectSource('view.vue', source).map(item => [item.line, item.rule]), [
    [10, 'comment-full-stop'], [10, 'comment-language'], [12, 'comment-full-stop'],
  ]);
  assert.deepEqual(inspectSource('view.vue', '<template><!-- 显示标签 --><p>中文。</p></template>'), []);
});

test('comment-like strings regular expressions and template text are not treated as comments', () => {
  const source = 'const value = "// 中文。"; const pattern = /\\/\\/中文。/; const text = `// 中文。 ${1} /* 中文。 */`;';
  assert.deepEqual(inspectSource('work.ts', source), []);
});

test('tool directives retain their syntax and check their explanation independently', () => {
  const valid = '// cspell:ignore foobar\n// prettier-ignore\n// @ts-expect-error 缺少必填字段\n// #ifdef H5\n// #endif';
  assert.deepEqual(inspectSource('work.ts', valid), []);
  assert.deepEqual(inspectSource('page.vue', '<template><!-- #ifdef H5 --><p/><!-- #endif --></template>'), []);
  const invalid = '// eslint-disable-next-line no-control-regex -- Allows the protocol characters';
  assert.deepEqual(inspectSource('work.ts', invalid).map(item => item.rule), ['comment-language']);
});

test('frontend and SDK errors must use their shared sentinel boundaries', () => {
  const path = '../project/cerunite-experience/layers/ui/app/composables/useThing.ts';
  const source = 'throw new Error("bad"); Error("bad"); throw new SyntaxError("bad"); throw new ApiError("bad"); throw new globalThis.TypeError("bad");';
  assert.equal(inspectSource(path, source).filter(item => item.rule === 'local-application-error').length, 5);
  assert.deepEqual(inspectSource(path, 'throw ErrInvalidInput;'), []);
  assert.deepEqual(inspectSource(path.replace('useThing.ts', 'useInterfaceErrors.ts'), 'new InterfaceError("invalid_input");'), []);
  const sdkPath = '../project/cerunite-sdk-ts/src/core.ts';
  const nativeFailures = inspectSource(sdkPath, 'new Error("transport failed"); Error("bad"); new globalThis.TypeError("bad");');
  assert.equal(nativeFailures.filter(item => item.rule === 'local-application-error').length, 3);
  assert.deepEqual(inspectSource(sdkPath, 'throw new SdkError(ErrNetworkError);'), []);
  const localFaults = inspectSource(sdkPath, 'new SdkFault("local"); new ApiFault("local", "local");');
  assert.equal(localFaults.filter(item => item.rule === 'local-application-error').length, 2);
  assert.deepEqual(inspectSource('../project/cerunite-sdk-ts/src/errors.ts', 'new Error("sdk failure");'), []);
  assert.deepEqual(inspectSource('../project/cerunite-sdk-ts/src/api-errors.ts', 'new Error("api failure");'), []);
  assert.deepEqual(inspectSource('../project/cerunite-experience/tests/errors.test.ts', 'new Error("fixture");'), []);
});

test('explicit project identity preserves error checks in independently named checkouts', () => {
  const source = 'throw new Error("bad");';
  assert.equal(inspectSource('src/client.ts', source, 'cerunite-sdk-ts').filter(item => item.rule === 'local-application-error').length, 1);
  const frontend = inspectSource('layers/ui/app/composables/useThing.ts', source, 'cerunite-experience');
  assert.equal(frontend.filter(item => item.rule === 'local-application-error').length, 1);
  assert.deepEqual(inspectSource('src/errors.ts', source, 'cerunite-sdk-ts'), []);
});

test('all callback shapes and test bodies have finite responsibility limits', () => {
  const work = Array.from({ length: 130 }, () => 'value++;').join('\n');
  for (const source of [
    `/** 执行任务 */ function run() { return wrap(() => {\n${work}\n}) }`,
    `server.on('request', async () => {\n${work}\n});`,
    `export default defineHandler(async function () {\n${work}\n});`,
    `/** 读取数据 */ export const api = { /** 加载数据 */ load: () => {\n${work}\n} };`,
    `class Reader { /** 加载数据 */ load = () => {\n${work}\n} }`,
  ]) {
    for (const path of ['work.ts', 'work.test.ts', 'src/test/helper.ts']) {
      const findings = inspectSource(path, source);
      assert.ok(findings.some(item => item.rule === 'function-responsibility-size'), path);
      assert.ok(findings.some(item => item.rule === 'function-paragraph'), path);
      assert.ok(findings.some(item => item.rule === 'function-section-comment'), path);
    }
  }
});

test('top-level script work and long lines cannot bypass function checks', () => {
  const work = Array.from({ length: 201 }, () => 'value++;').join('\n');
  for (const [path, source] of [['work.mjs', work], ['view.vue', `<script setup>\n${work}\n</script>`]]) {
    assert.ok(inspectSource(path, source).some(item => item.rule === 'module-responsibility-size'));
  }
  assert.ok(inspectSource('work.ts', `const value = '${'x'.repeat(161)}'`).some(item => item.rule === 'line-length'));
});

test('declaration comments cover component contracts default exports and public members', () => {
  for (const source of [
    'export enum Colour { Blue }', 'export default function () {}',
    'export default defineNuxtRouteMiddleware(() => {})', 'export default {}',
    '/** 读取数据 */ export interface Reader { read(): void; name: string }',
    'const props = defineProps<{ name: string }>()', 'defineEmits(["ready"])',
    '// eslint-disable-next-line\nexport function work() {}',
  ]) assert.ok(inspectSource('view.ts', source).some(item => item.rule === 'declaration-comment'), source);
  assert.deepEqual(inspectSource('route.ts', '/** 检查管理员权限 */\nexport default defineNuxtRouteMiddleware(() => {})'), []);
});

test('a component contract wrapped in a defaults call is documented by the comment on its statement', () => {
  const documented = [
    '<script setup lang="ts">', '/** 接收显示名称 */',
    'const props = withDefaults(defineProps<{ name?: string }>(), { name: "" })', '</script>',
  ].join('\n');
  assert.deepEqual(inspectSource('Named.vue', documented).filter(item => item.rule === 'declaration-comment'), []);
  const bare = documented.replace('/** 接收显示名称 */\n', '');
  assert.equal(inspectSource('Named.vue', bare).filter(item => item.rule === 'declaration-comment').length, 1);
});

test('whole comments reject sentence punctuation rationale malformed markers and signatures', () => {
  for (const [comment, rule] of [
    ['/** Reads a value. Explains the reason */', 'comment-full-stop'],
    ['/** Reads because a cache is shared */', 'comment-rationale'],
    ['// TODO fix later', 'comment-issue'], ['// FIXME(owner): fix later', 'comment-issue'],
    ['/** @author Fixture */', 'comment-attribution'], ['// Generated by fixture', 'comment-attribution'],
    ['/**\n * First description\n * Second description\n * Third description\n */', 'comment-description-size'],
  ]) assert.ok(inspectSource('work.ts', `${comment}\nconst value = 1;`).some(item => item.rule === rule));
  assert.deepEqual(inspectSource('work.ts', '// TODO(issue-123): 跟踪测试样例修复\n'), []);
});

test('styles and HTML comments retain offsets while quoted payloads remain data', () => {
  const source = '<template>中文内容。</template>\n<style>\n/* Displays the label. */\np::after { content: "/* 中文。 */" }\n</style>';
  assert.deepEqual(inspectSource('view.vue', source).map(item => [item.line, item.rule]), [[3, 'comment-full-stop'], [3, 'comment-language']]);
  assert.deepEqual(inspectSource('style.css', 'p::after { content: "/* 中文。 */" }'), []);
  assert.ok(inspectSource('view.html', '<!-- Reads values. Keeps more -->').some(item => item.rule === 'comment-full-stop'));
});

test('textual thrown values local subclasses and SDK scripts use error boundaries', () => {
  for (const source of [
    'throw "failure";', 'throw { message };', 'Promise.reject("failure")',
    'Promise.reject({ message })', 'class Failure extends Error {}',
  ]) {
    assert.ok(inspectSource('scripts/tool.mjs', source, 'cerunite-sdk-ts').some(item => item.rule === 'local-application-error'));
  }
  assert.ok(inspectSource('scripts/tool.mjs', 'throw new Error("failure");', 'cerunite-sdk-ts').some(item => item.rule === 'local-application-error'));
  assert.ok(inspectSource('work.ts', 'try { work(); } catch {}').some(item => item.rule === 'empty-catch'));
  assert.deepEqual(inspectSource('work.ts', 'try { work(); } catch { /* 保留缓存值 */ }'), []);
});

test('malformed script input cannot silently pass a source scan', () => {
  assert.ok(inspectSource('work.ts', 'const value = "').some(item => item.rule === 'source-parse'));
});
