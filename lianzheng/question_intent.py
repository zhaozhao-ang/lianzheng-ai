"""问题意图判定：先决定问的是哪一类事实，再选择证据与结论模板。

规则只看问题文本，不调用模型。意图顺序有意义：覆盖类问题常带“漏洞”“组件”，
必须先于扫描与列举判定；边界类问题常带“安全”，必须先于扫描。
"""
import re

# 只有在这类“指向某个实体”的问题上，才允许因为查不到实体而拒答。
PACKAGE_TOKEN = re.compile(r'@[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*|[a-z0-9][a-z0-9._-]*')
VERSION_ONLY = re.compile(r'\d+(?:\.\d+)+')
# 清单文件、格式名和方法名不是包名，不能因为“没在清单里”而拒答。
NON_PACKAGE = {'package-lock.json', 'package.json', 'node_modules', 'bom.json', 'sbom', 'cyclonedx',
               'openapi.json', 'requirements.txt', 'readme.md', 'bm25', 'tfidf', 'rrf', 'graphrag',
               'osv', 'gpt', 'llm', 'api', 'json', 'html', 'sqlite', 'npm', 'psd', 'uxp',
               'package', 'packages', 'dependencies', 'dependency', 'version', 'versions',
               'project', 'component', 'components', 'root', 'lock', 'file', 'files',
               'graph', 'rag', 'ai', 'js', 'ts', 'css', 'web', 'app', 'dev', 'prod', 'test', 'main', 'node'}
# “lodash 的依赖路径”“ms 是被哪个包带进来的”：紧跟在英文名字后的虚词说明它是被问的对象。
# 只靠“像不像包名”（连字符、作用域、数字）会漏掉 lodash、react 这类普通单词。
SUBJECT = re.compile(r'([A-Za-z0-9@][A-Za-z0-9@._/-]*)\s*'
                     r'(?=是怎么|是什么|是|的|有哪些|装了几|通过|在|出现|被)')

# 顺序即优先级：越靠前越先判定。
INTENTS = (
    ('boundary', re.compile(r'能证明|能否证明|可以证明|能保证|安全上线|可以上线|能上线|'
                            r'作为.{0,12}依据|是否安全|能不能上线')),
    ('action', re.compile(r'升级|修复|迁移|替换|补哪些|补充哪些|验证材料|检查要求|怎么处理|处理方案|兼容')),
    ('coverage', re.compile(r'覆盖情况|覆盖范围|清单覆盖|缺失关系|未知查询|多少组件|几个组件|'
                            r'没查过|未查过|没有.{0,6}查询结果|依赖图.{0,6}完整|依赖关系.{0,6}完整|'
                            r'图.{0,4}完整')),
    ('list', re.compile(r'几次|几处|几个|哪些版本|版本分别|分别是什么版本|都有哪些位置|分别在哪|'
                        r'安装位置和版本|位置和版本|不要合并|哪些安装位置|安装位置有哪些')),
    ('scan', re.compile(r'漏洞|扫描|查询状态|查过|查到了|公告')),
    ('path', re.compile(r'路径|引入|进入|带进|带进来|被谁|哪个包|从哪|依赖链|怎么来|装在哪|在哪')),
)


def classify_all(question):
    """按优先级返回全部命中的意图。复合问题会同时命中多个，不能只留第一个。"""
    return [(name, match.group(0)) for name, pattern in INTENTS
            if (match := pattern.search(question))]


def classify(question):
    """返回 (intent, matched_text)。没有命中时是 fallback。"""
    matches = classify_all(question)
    return matches[0] if matches else ('fallback', '')


def named_packages(question):
    """问题里可能指向包名的 token：像包名的，或语法上处于主语的。"""
    subjects = {raw.lower() for raw in SUBJECT.findall(question)}
    found = []
    for raw in PACKAGE_TOKEN.findall(question):
        if raw != raw.lower() or len(raw) < 2:
            continue
        token = raw.strip('.')
        if not token or token.isdigit() or token in NON_PACKAGE or VERSION_ONLY.fullmatch(token):
            continue
        if token.startswith(('ghsa-', 'cve-')):
            continue
        looks_like_package = ('-' in token or '/' in token or any(character.isdigit() for character in token)
                              or question.find(raw + '@') >= 0 or token in subjects)
        if looks_like_package and token not in found:
            found.append(token)
    return found


def missing_packages(question, nodes):
    """问题点名的包名中，本快照没有声明的那些。

    大写开头的不动，避免把 React 组件名当成包名；格式名、方法名与通用英文词在
    ``NON_PACKAGE`` 里排除。
    """
    known = {(node.get('name') or '').strip().lower() for node in nodes}
    return [token for token in named_packages(question) if token not in known]
