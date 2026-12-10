#!/usr/bin/env bash
# 将产品快照与选定版本的规范标准进行比较
set -euo pipefail

# 在没有标准远程连接的情况下，保留本地快照验证在检出过程中的作用
if [[ -z ${CERUNITE_STANDARDS_URL:-} && -z ${CERUNITE_STANDARDS_REF:-} ]]; then
  printf '%s\n' 'Canonical standards comparison needs a configured repository and revision'
  exit 0
fi

if [[ -z ${CERUNITE_STANDARDS_URL:-} || -z ${CERUNITE_STANDARDS_REF:-} ]]; then
  printf '%s\n' 'Set both CERUNITE_STANDARDS_URL and CERUNITE_STANDARDS_REF' >&2
  exit 1
fi

# 接受一个无凭据的 HTTPS 地址，并解析一个源修订版本
node --input-type=module -e '
try {
  const url = new URL(process.env.CERUNITE_STANDARDS_URL)
  if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) process.exitCode = 1
} catch {
  process.exitCode = 1
}' || { printf '%s\n' 'Set a credential-free HTTPS canonical standards repository URL' >&2; exit 1; }
checkout=$(pwd -P)
product=$(node -p 'require("./.standards/manifest.json").project')
canonical=$(mktemp -d)
trap 'rm -rf -- "$canonical"' EXIT
git -C "$canonical" init --quiet
GIT_ALLOW_PROTOCOL=https GIT_TERMINAL_PROMPT=0 git -C "$canonical" fetch --quiet --depth 1 -- \
  "$CERUNITE_STANDARDS_URL" "$CERUNITE_STANDARDS_REF"
git -C "$canonical" checkout --quiet --detach FETCH_HEAD
printf 'Canonical standards revision %s\n' "$(git -C "$canonical" rev-parse HEAD)"
node "$canonical/tools/standards-bundle.mjs" --check --product "$product" --checkout "$checkout"
