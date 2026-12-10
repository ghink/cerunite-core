/** 去除注释定界符，保留说明文字原有的换行 */
export function commentDescription(text) {
  return text.replace(/^\s*(?:\/\*+|<!--)/, '').replace(/(?:\*\/|-->)\s*$/, '')
    .split('\n').map(line => line.replace(/^\s*(?:\/\/|\*|#(?=\s|$)|--)\s?/, '').trim()).join('\n').trim();
}

/** 区分功能描述与工具指令和问题标记 */
export function functionalDescription(text) {
  const description = commentDescription(text);
  return (/\p{Script=Han}/u.test(description) || description.split(/\s+/).length >= 2)
    && !/^(?:@|eslint|prettier|cspell|TODO|FIXME|nolint|#(?:ifdef|ifndef|else|endif)|#?\s*region)\b/.test(description);
}

/** 提取指令附带的说明，忽略工具需要按原样读取的部分 */
function explanatoryText(line) {
  const text = line.trim();
  if (/^eslint-(?:disable|enable)\b/.test(text)) return text.match(/\s--\s+(.+)$/)?.[1] ?? '';
  if (/^@ts-(?:expect-error|ignore)\b/.test(text)) return text.replace(/^@ts-\S+\s*/, '');
  if (/^(?:cspell:|prettier-ignore\b|#(?:ifdef|ifndef|else|endif)\b|\/\s*<reference\b)/.test(text)) return '';
  return text;
}

/** 检查一条完整评论的语言、标点符号、问题语法和归属信息 */
export function commentRules(raw) {
  const text = commentDescription(raw), rules = [];
  if (/[.。](?:\s|$)/.test(text)) rules.push('comment-full-stop');
  if (text.split('\n').map(explanatoryText).some(line => line && !/\p{Script=Han}/u.test(line))) rules.push('comment-language');
  if (/\b(?:because|so that|otherwise|this avoids|this also|trade-off)\b/i.test(text)) rules.push('comment-rationale');
  if (/(?:@author\b|\bauthor:|co-authored-by|generated (?:by|with)|[\w.%+-]+@[\w.-]+\.[a-z]{2,})/i.test(text)) rules.push('comment-attribution');
  if (text.split('\n').some(line => /\b(?:TODO|FIXME)\b/.test(line) && !/^\s*(?:TODO|FIXME)\(issue-[1-9]\d*\): \S/.test(line))) rules.push('comment-issue');
  if (text.split('\n').length > 2 || [...text].length > 200) rules.push('comment-description-size');
  return rules;
}

/** 报告未完成的源段落和大量内容中缺失的描述 */
export function bodyRules(lines, test = false) {
  const rules = [];
  if (lines.length > (test ? 120 : 60)) rules.push('function-responsibility-size');
  let run = 0, maximum = 0;
  for (const line of lines.slice(1, -1)) {
    run = line.trim() ? run + 1 : 0;
    maximum = Math.max(maximum, run);
  }
  if (maximum > 20) rules.push('function-paragraph');
  if (lines.length > 40 && !lines.slice(1, -1).some(line => /^\s*(?:\/\/|\/\*|#)/.test(line))) rules.push('function-section-comment');
  return rules;
}
