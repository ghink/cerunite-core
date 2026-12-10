"""解析 Python 注释和声明的文档字符串，无需执行源码"""

import ast
import io
import json
import sys
import tokenize


def comments(source):
    """收集带有原始字符偏移量的令牌注释和文档字符串"""
    lines = source.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))

    # 在原始源代码位置标识文档字符串
    tree = ast.parse(source)
    documented = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if ast.get_docstring(node, clean=False) is not None:
                value = node.body[0].value
                prefix = lines[value.lineno - 1].encode()[:value.col_offset].decode()
                documented.add((value.lineno, len(prefix)))

    # 收集评论令牌，保留其原始的 UTF-16 坐标空间
    result = []
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT and not (token.start == (1, 0) and token.string.startswith("#!")):
            text = token.string[1:]
        elif token.type == tokenize.STRING and token.start in documented:
            text = ast.literal_eval(token.string)
        else:
            continue
        start = offsets[token.start[0] - 1] + token.start[1]
        end = offsets[token.end[0] - 1] + token.end[1]
        result.append({"pos": len(source[:start].encode("utf-16-le")) // 2,
                       "end": len(source[:end].encode("utf-16-le")) // 2, "text": text})
    return result


def declarations(source):
    """报告声明范围及文档，无需执行 Python 代码"""
    tree = ast.parse(source)
    result = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            result.append({"name": node.name, "line": node.lineno,
                           "end": node.end_lineno,
                           "function": not isinstance(node, ast.ClassDef),
                           "description": ast.get_docstring(node, clean=True) or ""})
    top_level = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
                             ast.Import, ast.ImportFrom)):
            continue
        top_level.update(range(node.lineno, node.end_lineno + 1))
    return {"declarations": result, "top_level_lines": len(top_level)}


def main():
    """将提取的注释或受限的语法错误转换为 JSON 格式"""
    try:
        source = sys.stdin.read()
        print(json.dumps({"comments": comments(source), **declarations(source)}))
    except (SyntaxError, ValueError, tokenize.TokenError, IndentationError):
        print(json.dumps({"error": "invalid python source"}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
