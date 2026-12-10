import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { dockerComments, infrastructureFiles, inspectInfrastructure, pythonComments, shellComments, yamlComments } from './infrastructure-standards.mjs';

// cspell:ignore behavior payloadxx spellingxx

test('YAML token comments preserve quoted flow and block scalar data', () => {
  const source = `uri: https://example.test/#fragment
quoted: '# 中文。'
flow: {value: "# 中文。"} # Checks flow
text: | # Describes text
  # 中文。
  payload data
escaped: 'quoted ''# data'''
# Checks state
`;
  assert.deepEqual(yamlComments(source).map(value => value.text.trim()), ['Checks flow', 'Describes text', 'Checks state']);
});

test('shell comments preserve strings parameter operators here strings and heredoc bodies', () => {
  const source = `#!/usr/bin/env bash
value='literal # 中文。'
quoted="literal # 中文。"
ansi=$'escaped \\' # 中文。'
escaped=\\#data
suffix=\${value#prefix}
length=\${#value}
number=$((16#ff))
cat <<< '# 中文。'
cat <<'EOF' <<-NEXT
# 中文。
EOF
\t# 中文。
\tNEXT
# Checks state
`;
  assert.deepEqual(shellComments(source).map(value => value.text.trim()), ['Checks state']);
});

test('shell comments inside command substitutions retain their original source offsets', () => {
  const source = 'value="$(\n # Checks nested state\n printf \'# 中文。\'\n)"\n# Checks outer state\n';
  const comments = shellComments(source);
  const locations = comments.map(value => [source.slice(0, value.pos).split('\n').length, value.text.trim()]);
  assert.deepEqual(locations, [[2, 'Checks nested state'], [5, 'Checks outer state']]);
  assert.deepEqual(shellComments('value=`\n# Checks state\nprintf yes\n`').map(value => value.text.trim()), ['Checks state']);
});

test('shell delimiter quoting and arithmetic operators preserve executable and literal boundaries', () => {
  const source = ['value=$((3 << 2))', '((value <<= 2))', 'value=${value:-"} # 中文。"}', "cat <<E'OF'", '# 中文。', 'EOF', '# Checks state'].join('\n');
  assert.deepEqual(shellComments(source).map(value => value.text.trim()), ['Checks state']);
});

test('Python comments and declaration descriptions exclude assigned strings and shebangs', () => {
  const source = `#!/usr/bin/env python3
"""Describes the module"""
value = "emoji 😀 # 中文。" # Checks value
data = """# 中文。
literal content"""
def work():
    """Returns the result"""
    return "# 中文。"
`;
  const comments = pythonComments(source);
  assert.deepEqual(comments.map(value => value.text.trim()), ['Describes the module', 'Checks value', 'Returns the result']);
  assert.equal(source.slice(comments[1].pos, comments[1].end), '# Checks value');
});

test('Docker comments preserve parser directives instruction literals and heredoc payloads', () => {
  const source = `# syntax=docker/dockerfile:1
# escape=\\
FROM alpine:3
RUN echo '# 中文。'
RUN ["echo", "<<EOF # 中文。"]
COPY <<'EOF' /data.txt
# 中文。
EOF
# Describes the image
`;
  assert.deepEqual(dockerComments(source).map(value => value.text.trim()), ['Describes the image']);
});

test('Docker parser directives apply only before ordinary source and ENV values are literal', () => {
  const source = '# syntax=docker/dockerfile:1\nFROM alpine:3\nENV value=<<EOF\n# syntax=ordinary comment.\n';
  assert.deepEqual(dockerComments(source).map(value => value.text.trim()), ['syntax=ordinary comment.']);
});

test('Docker continued instructions preserve heredoc payloads and custom parser escapes', () => {
  for (const escape of ['\\', '`']) {
    const source = [
      `# escape=${escape}`, 'FROM alpine:3', `RUN ${escape}`, '# Describes the instruction',
      " <<'EOF'", '# 中文。', 'EOF', '# Describes the image',
    ].join('\n');
    const comments = dockerComments(source);
    assert.deepEqual(comments.map(value => value.text.trim()), ['Describes the instruction', 'Describes the image']);
    assert.equal(source.slice(comments[1].pos, comments[1].end), '# Describes the image');
  }
});

test('infrastructure checks reject real comment language punctuation and British spelling only', async () => {
  const settings = { version: '0.2', language: 'en-GB' };
  for (const path of ['fixture.yaml', 'fixture.sh', 'fixture.py', 'Dockerfile']) {
    const prefix = path === 'fixture.yaml' ? 'value: "payloadxx # 中文。"' : path === 'fixture.py' ? 'value = "payloadxx # 中文。"' : 'echo "payloadxx # 中文。"';
    const findings = await inspectInfrastructure(path, `${prefix}\n# 检查状态。\n# Checks the value.\n# 检查 spellingxx\n`, settings);
    const style = findings.filter(value => value.rule !== 'comment-spelling').map(value => [value.line, value.rule]);
    assert.deepEqual(style, [[2, 'comment-full-stop'], [3, 'comment-full-stop'], [3, 'comment-language']]);
    assert.ok(findings.some(value => value.line === 4 && value.word === 'spellingxx'));
    assert.ok(!findings.some(value => value.word === 'payloadxx'));
    assert.deepEqual(await inspectInfrastructure(path, '# 检查 authorisation 和 behaviour 的拼写\n', settings), []);
    assert.ok((await inspectInfrastructure(path, '# 检查 behavior 的拼写\n', settings)).some(value => value.word === 'behavior'));
  }
  assert.deepEqual((await inspectInfrastructure('fixture.py', '"""描述任务。"""\n', settings)).map(value => value.rule), ['comment-full-stop']);
  assert.deepEqual(await inspectInfrastructure('fixture.yaml', '# urls:\n#   api: "https://example.com"\n', settings), []);
});

test('failed extraction cannot silently accept malformed source', async () => {
  const settings = { version: '0.2', language: 'en-GB' };
  for (const [path, source] of [['fixture.py', 'value = "'], ['fixture.sh', 'cat <<EOF\nvalue\n'], ['Dockerfile', 'COPY <<EOF /data\nvalue\n']]) {
    assert.deepEqual(await inspectInfrastructure(path, source, settings), [{ path, line: 1, rule: 'comment-parser' }]);
  }
});

test('configuration comments retain their line numbers and ignore hash characters in values', async () => {
  const settings = { version: '0.2', language: 'en-GB' };
  for (const name of ['Makefile', 'Caddyfile', 'Caddyfile.smoke', '.env.example', '.gitignore', '.dockerignore', '.npmrc']) {
    const results = await inspectInfrastructure(name, 'path=https://example.test/#fragment\n# 设置值。\n', settings);
    assert.deepEqual(results.map(({ line, rule }) => [line, rule]), [[2, 'comment-full-stop']]);
  }
});

test('first-party package manifests reject attribution fields and malformed JSON', async () => {
  const settings = { version: '0.2', language: 'en-GB' };
  const findings = await inspectInfrastructure('package.json', '{"private":true,"author":"Fixture","contributors":[]}', settings);
  assert.deepEqual(findings.map(value => [value.rule, value.word]), [
    ['package-attribution', 'author'], ['package-attribution', 'contributors'],
  ]);
  assert.deepEqual(await inspectInfrastructure('package.json', '{"private":true}', settings), []);
  assert.equal((await inspectInfrastructure('package.json', '{', settings))[0].rule, 'package-parser');
});

test('maintained infrastructure excludes generated locks dependencies and separate licence notices', async () => {
  const directory = await mkdtemp(resolve(tmpdir(), 'cerunite-infrastructure-standards-'));
  try {
    for (const name of ['.gitea', '.standards', 'node_modules', '.cache']) await mkdir(resolve(directory, name));
    for (const path of [
      'config.yaml', 'Dockerfile', 'tool.py', 'deploy.sh', '.gitea/ci.yml', '.standards/config.yaml',
      'node_modules/config.yaml', '.cache/config.yaml', 'pnpm-lock.yaml', 'LICENSE.py',
      'THIRD_PARTY_NOTICES.yaml', 'Makefile', '.env', '.env.example',
    ]) {
      await writeFile(resolve(directory, path), '# Required retained notice.\n');
    }
    assert.deepEqual((await infrastructureFiles(directory)).map(path => path.slice(directory.length + 1)),
      ['.env.example', '.gitea/ci.yml', 'Dockerfile', 'Makefile', 'config.yaml', 'deploy.sh', 'tool.py']);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test('Python and shell declarations require descriptions and bounded work', async () => {
  const settings = { version: '0.2', language: 'en-GB' };
  const python = `def work():\n${'    value += 1\n'.repeat(65)}`;
  const shell = `work() {\n${'  value=1\n'.repeat(65)}}\n`;
  for (const [path, source] of [['fixture.py', python], ['fixture.sh', shell]]) {
    const findings = await inspectInfrastructure(path, source, settings);
    for (const rule of ['declaration-comment', 'function-responsibility-size', 'function-paragraph', 'function-section-comment']) {
      assert.ok(findings.some(item => item.rule === rule), `${path}: ${rule}`);
    }
  }
  assert.ok((await inspectInfrastructure('fixture.py', 'class Reader:\n    pass\n', settings)).some(item => item.rule === 'declaration-comment'));
});

test('shell function lookalikes in quoted data and heredocs are not declarations', async () => {
  const source = [
    'value="missing() {', ' value=1', '}"', "cat <<'EOF'", 'missing() {', ' value=1', '}', 'EOF',
    '# 读取数值', 'read_values() {', ' printf yes', '}',
  ].join('\n');
  const findings = await inspectInfrastructure('fixture.sh', source, { version: '0.2', language: 'en-GB' });
  assert.deepEqual(findings, []);
});

test('infrastructure comments reject hidden sentences markers and signatures', async () => {
  const settings = { version: '0.2', language: 'en-GB' };
  for (const path of ['fixture.yaml', 'fixture.sh', 'fixture.py', 'Dockerfile']) {
    for (const [text, rule] of [
      ['Reads values. Explains more', 'comment-full-stop'],
      ['Reads because the cache is shared', 'comment-rationale'],
      ['TODO fix later', 'comment-issue'], ['Generated by fixture', 'comment-attribution'],
    ]) assert.ok((await inspectInfrastructure(path, `# ${text}\n`, settings)).some(item => item.rule === rule));
  }
  const python = '"""First description\nSecond description\nThird description"""\n';
  assert.ok((await inspectInfrastructure('fixture.py', python, settings)).some(item => item.rule === 'comment-description-size'));
});

test('Python and shell module work has an explicit upper bound', async () => {
  const settings = { version: '0.2', language: 'en-GB' };
  for (const path of ['fixture.py', 'fixture.sh']) {
    const source = 'value=1\n'.repeat(201);
    assert.ok((await inspectInfrastructure(path, source, settings)).some(item => item.rule === 'module-responsibility-size'));
  }
});

test('infrastructure source lines retain a finite width outside comments', async () => {
  for (const path of ['fixture.py', 'fixture.sh', 'fixture.yaml', 'Dockerfile']) {
    const findings = await inspectInfrastructure(path, `value='${'x'.repeat(161)}'`, { version: '0.2', language: 'en-GB' });
    assert.ok(findings.some(item => item.rule === 'line-length'), path);
  }
});
