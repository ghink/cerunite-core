import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { spellCheckDocument } from 'cspell-lib';
import { inspectFilename, spellingFiles, spellingSettings } from './spelling.mjs';

const settings = await spellingSettings();
const pairs = settings.flagWords.map(entry => entry.split(': '));

/** 查找与一种必需的英式拼写相关的禁止拼写 */
function variant(preferred) {
  const pair = pairs.find(([, value]) => value === preferred);
  assert.ok(pair, `Missing spelling rule for ${preferred}`);
  return pair[0];
}

/** 使用实际的工作空间或捆绑的策略对测试数据进行验证 */
async function check(text, path = 'fixture.ts') {
  const result = await spellCheckDocument(
    { uri: pathToFileURL(resolve(tmpdir(), path)).href, text },
    { noConfigSearch: true, forceCheck: true },
    settings,
  );
  assert.ok(!result.errors?.length && !result.configErrors?.length && !result.dictionaryErrors?.size);
  return result.issues;
}

test('explicit forbidden variants override every enabled language dictionary', async () => {
  assert.ok(pairs.length >= 200);
  const text = pairs.map(([word]) => word).join(' ');
  for (const extension of ['go', 'ts', 'vue', 'json', 'md', 'sql', 'css', 'html', 'mts']) {
    const issues = await check(text, `fixture.${extension}`);
    const rejected = new Set(issues.filter(issue => issue.isFlagged).map(issue => issue.text));
    assert.equal(rejected.size, pairs.length, extension);
    for (const [word, preferred] of pairs) {
      const issue = issues.find(value => value.text === word);
      assert.ok(issue.suggestions.includes(preferred), `${extension}: ${preferred}`);
    }
  }
});

// 验证实际命令配置与维护的测试数据是否一致
test('the spelling command discovers every configured source kind and lock-named code', async () => {
  const root = await mkdtemp(resolve(tmpdir(), 'cerunite-spelling-command-'));
  const project = resolve(root, 'project/cerunite-core');
  const independent = settings.globRoot === '..';
  const configuration = independent ? resolve(project, '.standards') : resolve(root, 'support');
  const cwd = independent ? project : configuration;
  try {
    await mkdir(configuration, { recursive: true });
    await mkdir(project, { recursive: true });
    const config = resolve(configuration, 'cspell.json');
    await writeFile(config, JSON.stringify(settings));
    for (const name of ['AGENTS.md', 'README.md', 'package.json', 'Makefile']) {
      await writeFile(resolve(configuration, name), '');
    }
    const neighbour = resolve(root, 'project/unrelated');
    await mkdir(neighbour, { recursive: true });
    await writeFile(resolve(neighbour, 'outside.sql'), variant('centre'));
    if (independent) await writeFile(resolve(configuration, 'excluded.sql'), variant('centre'));

    const paths = ['schema.sql', 'main.css', 'index.html', 'runtime.js', 'api.mts', 'code.go.inc', 'lock_failure_test.js'];
    if (settings.files.some(glob => /[,\{]go[,}]/.test(glob))) paths.push('lock_failure_test.go');
    for (const path of paths) await writeFile(resolve(project, path), variant('centre'));
    const command = [fileURLToPath(import.meta.resolve('cspell/bin')), '--no-progress', '--no-config-search', '--config', config];

    const rejected = spawnSync(process.execPath, command, { cwd, encoding: 'utf8', timeout: 20000 });
    assert.equal(rejected.status, 1, rejected.error?.message || rejected.stderr);
    for (const path of paths) {
      assert.ok(`${rejected.stdout}${rejected.stderr}`.includes(path), `${path}: ${rejected.stdout}${rejected.stderr}`);
    }
    assert.ok(!`${rejected.stdout}${rejected.stderr}`.includes('outside.sql'));
    assert.ok(!`${rejected.stdout}${rejected.stderr}`.includes('excluded.sql'));
    for (const path of paths) await writeFile(resolve(project, path), 'centre');
    const accepted = spawnSync(process.execPath, command, { cwd, encoding: 'utf8', timeout: 20000 });
    assert.equal(accepted.status, 0, accepted.error?.message || accepted.stderr);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('required British forms cover the project terminology and remain accepted', async () => {
  for (const word of [
    'centre', 'colour', 'behaviour', 'initialise', 'organisation', 'authorisation', 'authorised',
    'unauthorised', 'authoriser', 'customise', 'recognise', 'unrecognised', 'serialise', 'localised',
    'normalises', 'synchronises', 'catalogue', 'cancelled', 'licence', 'licences', 'artefact', 'grey',
    'analyse', 'labelled', 'prioritise', 'travelled', 'defence', 'favourite', 'dialogue', 'tokenise',
  ]) variant(word);
  assert.deepEqual(await check(pairs.map(([, preferred]) => preferred).join(' ')), []);
  assert.deepEqual(await check('computer program programs licensed licensing'), []);
  assert.ok(!settings.words.some(word => pairs.some(([forbidden]) => forbidden === word)));
});

test('capitalisation and compound identifiers cannot hide forbidden prose', async () => {
  const word = variant('authorisation');
  const titled = word[0].toUpperCase() + word.slice(1);
  for (const text of [word.toUpperCase(), `${titled}URL`, `// ${titled} granted`, `${variant('authorised')} applications`]) {
    assert.ok((await check(text)).some(issue => issue.isFlagged), text);
  }
});

test('protocol fields headers and third-party constants retain their specified spelling', async () => {
  for (const text of [
    'authorization_code authorization_endpoint authorization_pending',
    'device_authorization_endpoint authorization_response_iss_parameter_supported unauthorized_client',
    '"Authorization" Authorization: Bearer /authorize?state=value',
    'authorizer_appid authorizer_access_token authorizer_refresh_token authorization_info',
    '<InfoType>authorized</InfoType><InfoType>updateauthorized</InfoType>',
    'context.Canceled http.StatusUnauthorized HTMLDialogElement',
    'import tokenize; tokenize.generate_tokens',
    "document.createElement('dialog')",
  ]) assert.ok(!(await check(text)).some(issue => issue.isFlagged), text);

  const word = variant('authorised');
  assert.ok(!(await check(`case "${word}":`, 'internal/service/identity/wechat_callback.go')).some(issue => issue.isFlagged));
  assert.ok((await check(`case "${word}":`, 'internal/service/account/account.go')).some(issue => issue.isFlagged));
});

test('authorisation spelling distinguishes wire fields from database identifiers', async () => {
  const legacyWord = variant('authorisation');
  const legacyTable = `oidc_device_${variant('authorisations')}`;
  const field = `allow_device_${legacyWord}`;
  const initial = 'internal/infra/database/migrations/001_initial.sql';
  const fieldSelector = `SELECT client.${field} FROM oidc_clients AS client`;

  assert.deepEqual(await check(`SELECT policy->>'${field}' FROM oidc_clients;`, initial), []);
  assert.ok((await check(`CREATE TABLE ${legacyTable} (id text);`, initial)).some(issue => issue.isFlagged));
  assert.ok((await check(fieldSelector, initial)).some(issue => issue.isFlagged));
  assert.ok((await check(`-- Validate ${legacyWord}`, initial)).some(issue => issue.isFlagged));
  assert.ok((await check(fieldSelector, 'internal/service/oidc/storage.go')).some(issue => issue.isFlagged));
  assert.deepEqual(await check(`{"${field}": true}`, 'device.json'), []);
  assert.deepEqual(await check(`const enabled = application.${field}`, 'application.ts'), []);
});

test('only exact published binding names retain their model spelling', async () => {
  const word = variant('authorisation');
  const titled = word[0].toUpperCase() + word.slice(1);
  const field = `Device${titled}Enabled`;
  assert.deepEqual(await check(field, 'api/models.go'), []);
  assert.ok((await check(field, 'internal/model/identity.go')).some(issue => issue.isFlagged));
  assert.ok((await check(`${field}DuringLogin`, 'api/models.go')).some(issue => issue.isFlagged));
});

test('style exceptions preserve wire syntax without permitting ordinary prose', async () => {
  const colour = variant('colour'), centre = variant('centre');
  const style = `p { ${colour}: red; background-${colour}: blue; text-align: ${centre}; --${colour}-primary: red }`;
  const html = `<dialog class="items-${centre} bg-gray-100">text</dialog>`;
  for (const extension of ['css', 'vue', 'html']) {
    assert.ok(!(await check(`${style}\n${html}`, `fixture.${extension}`)).some(issue => issue.isFlagged));
    assert.ok((await check(`/* Account ${centre} ${colour} */`, `fixture.${extension}`)).some(issue => issue.isFlagged));
  }
  assert.ok((await check(`// Account ${centre} ${colour}`)).some(issue => issue.isFlagged));
});

test('accessibility role tokens keep their specified spelling in markup and nowhere else', async () => {
  const token = variant('dialogue'), popup = ['aria', 'has' + 'popup'].join('-');
  const markup = `<nav :role="modal ? '${token}' : undefined"></nav><button ${popup}="${token}"></button>`;
  for (const extension of ['vue', 'html']) {
    assert.ok(!(await check(markup, `fixture.${extension}`)).some(issue => issue.isFlagged), extension);
    assert.ok((await check(`<p title="${token}">Open the ${token}</p>`, `fixture.${extension}`)).some(issue => issue.isFlagged));
  }
  assert.ok((await check(`const role = "${token}"`)).some(issue => issue.isFlagged));
});

test('filenames use British spelling even when an equivalent token is a protocol field', async () => {
  for (const [preferred, extension] of [['catalogue', 'go'], ['finalise', 'mjs'], ['localised', 'vue'], ['authorisation', 'sql']]) {
    assert.ok((await inspectFilename(`${variant(preferred)}.${extension}`, settings)).some(issue => issue.rule === 'filename-spelling'));
    assert.deepEqual(await inspectFilename(`${preferred}.${extension}`, settings), []);
  }
});

test('only the registered protocol page keeps its wire spelling in the filename', async () => {
  const legacyWord = variant('authorisation');
  const activation = variant('authorise');
  const namespace = 'internal/infra/database/migrations';
  assert.deepEqual(await inspectFilename(`apps/account/app/pages/${activation}.vue`, settings), []);

  for (const path of [
    `${namespace}/002_device_${legacyWord}.sql`,
    `apps/account/app/components/${activation}.vue`,
  ]) {
    assert.ok((await inspectFilename(path, settings)).some(issue => issue.rule === 'filename-spelling'), path);
  }
});

test('maintained file discovery includes styles modules overlays and lock-named source', async () => {
  const root = await mkdtemp(resolve(tmpdir(), 'cerunite-spelling-'));
  try {
    await mkdir(resolve(root, 'node_modules'));
    const paths = [
      'schema.sql', 'main.css', 'index.html', 'runtime.js', 'api.mts', 'code.go.inc',
      'Makefile', 'Caddyfile', 'Dockerfile', 'lock_failure_test.go', 'clock.ts',
      'package-lock.json', 'pnpm-lock.yaml', 'go.sum', 'LICENSE.md', 'node_modules/tool.ts',
    ];
    for (const path of paths) await writeFile(resolve(root, path), 'fixture');
    const found = (await spellingFiles(root)).map(path => path.slice(root.length + 1));
    assert.deepEqual(found, paths.slice(0, 11).sort());
    assert.ok(!settings.ignorePaths.includes('**/*lock*'));
    assert.ok(!settings.ignorePaths.includes('**/*.sql'));
    for (const extension of ['sql', 'css', 'html', 'js', 'mts']) {
      assert.ok(settings.files.some(glob => glob.includes(extension)), extension);
    }
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test('SQL object names and browser prose are checked alongside source comments', async () => {
  const table = variant('catalogue'), label = variant('centre');
  assert.ok((await check(`CREATE TABLE ${table} (id text);`, 'fixture.sql')).some(issue => issue.isFlagged));
  assert.ok((await check(`<p>Account ${label}</p>`, 'fixture.html')).some(issue => issue.isFlagged));
  assert.ok((await check(`const value = '${label}';`, 'fixture.mts')).some(issue => issue.isFlagged));
});

test('required notice filenames retain their convention without permitting ordinary nouns', async () => {
  assert.ok(!(await check("'LICENSE.md' /^(?:LICENSE|LICENCE)/")).some(issue => issue.isFlagged));
  const noun = variant('licence');
  assert.ok((await check(`'${noun}'`)).some(issue => issue.isFlagged));
});

test('historical finding rows retain quoted evidence while new handbook prose remains checked', async () => {
  const word = variant('centre');
  const issues = await check(`| auth-1 | ${word} |\nAccount ${word}`, 'source-review-repair-handbook-2026-11-14.md');
  assert.equal(issues.filter(issue => issue.isFlagged).length, 1);
});
