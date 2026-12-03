"""Read-only presentation of captured project evidence, without model or I/O.

Cards describe what the selected material supports and what remains unknown.
Retrieval paths are structural evidence, not proof of exploitability or a fix.
"""
import json
import re

from .task_compare import digest


def evidence_identity(snapshot_id, identifier, title, text, locator, excerpt, extra):
    """Fingerprint one item, not its context-dependent download wrapper.

    A document addition changes every public evidence id and URL. It must not
    make an unchanged component or advisory appear edited in a before/after
    comparison. Keep full (untruncated) source content in this fingerprint.
    """
    try:
        content = json.loads(excerpt)
    except (TypeError, ValueError):
        content = excerpt
    if extra.get('kind') == 'scan' and isinstance(content, dict):
        content = {key: value for key, value in content.items() if key != 'fetched_at'}
    semantic = {key: extra[key] for key in (
        'kind', 'ref', 'version', 'package', 'target_version', 'vulnerability', 'source',
        'trust', 'line_start', 'column_start', 'line_end', 'column_end') if key in extra}
    if 'relations' in extra:
        semantic['relations'] = [{key: edge[key] for key in (
            'source', 'target', 'locator', 'source_lock_locator', 'target_lock_locator') if key in edge}
            for edge in extra['relations']]
    return {'stable_key': 'item-' + digest([snapshot_id, identifier])[:32],
            'content_sha256': digest({'title': title, 'text': text, 'locator': locator,
                                      'source_content': content, 'semantic': semantic})}


def project_brief(state):
    """Use only the already captured read transaction, including empty imports."""
    source = state['source']; coverage = state['coverage']
    components = sorted((n for n in state['graph']['nodes'] if not n['root']),
                        key=lambda n: (n['name'], n['version'], n['id']))
    notes = ['本简报来自当前保存的清单、查询记录与项目文档；生成简报不会发起模型或漏洞查询。',
             '依赖图连通、公告查询完成或导入的测试说明，都不等于本系统已经验证修复或运行测试。']
    if not coverage['graph_complete']:
        notes.append('清单存在依赖关系或身份信息缺口；无法确认完整路径，缺失部分继续标记为未知。')
    if coverage['unknown_components']:
        notes.append(f"{coverage['unknown_components']} 个组件尚未取得完整查询结论；不能把未知当作无风险。")
    suggestions = []
    if components:
        # Prefer a package with actual supplementary material for a useful
        # question, then one with saved advisories, finally a declared package.
        documented = {(d['package'], d['version']) for d in state['knowledge']}
        node = next((n for n in components if (n.get('package_name'), n.get('package_version')) in documented), None)
        if node is None:
            node = next((n for n in components if state['scans'].get(n['id'], {}).get('data', {}).get('vulns')), components[0])
        package = node['name'] + ('@' + node['version'] if node['version'] else '')
        suggestions.append({'id': 'paths', 'label': '解释引入路径',
                            'question': f'{package} 是通过哪些依赖路径引入当前项目的？'})
        suggestions.append({'id': 'coverage', 'label': '核对查询与缺口',
                            'question': f'关于 {package}，当前保存了哪些漏洞查询证据，还有哪些信息未知？'})
        suggestions.append({'id': 'documents', 'label': '核对处理依据' if documented else '准备补充资料',
                            'question': (f'现有 {package} 项目文档支持哪些处理建议，哪些仍需验证？' if documented else
                                         f'如果处理 {package}，还需要补充哪些项目说明和验证记录？')})
    else:
        notes.append('当前清单没有非根组件；先补充带组件和依赖声明的清单，再回答具体包的问题。')
        suggestions.append({'id': 'empty-coverage', 'label': '查看清单缺口',
                            'question': '当前项目清单的覆盖情况是什么，还需要补充哪些组件和依赖信息？'})
    return {**state['binding'], 'project': source['project'], 'label': source['label'],
            'format': source['format'], **{key: coverage[key] for key in (
                'component_count', 'checked_components', 'unknown_components', 'graph_complete', 'knowledge_documents')},
            'issue_count': len(coverage['issues']), 'suggestions': suggestions, 'notes': notes}


def _compact(text, limit=300):
    text = ' '.join(str(text).split())
    return text if len(text) <= limit else text[:limit] + '…'


# 只有在这类“指向某个实体”的问题上，才允许因为查不到实体而拒答。
ENTITY_INTENT = re.compile(r'路径|引入|依赖|位置|版本|漏洞|公告|扫描|升级|修复|组件|包')
PACKAGE_TOKEN = re.compile(r'@[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*|[a-z0-9][a-z0-9._-]*')
VERSION_ONLY = re.compile(r'\d+(?:\.\d+)+')
# 清单文件、格式名和方法名不是包名，不能因为“没在清单里”而拒答。
NON_PACKAGE = {'package-lock.json', 'package.json', 'node_modules', 'bom.json', 'sbom', 'cyclonedx',
               'openapi.json', 'requirements.txt', 'readme.md', 'bm25', 'tfidf', 'rrf', 'graphrag',
               'osv', 'gpt', 'llm', 'api', 'json', 'html', 'sqlite', 'npm', 'psd', 'uxp',
               'package', 'packages', 'dependencies', 'dependency', 'version', 'versions',
               'project', 'component', 'components', 'root', 'lock', 'file', 'files',
               'graph', 'rag', 'ai', 'js', 'ts', 'css', 'web', 'app', 'dev', 'prod', 'test', 'main', 'node'}
# “lodash 的依赖路径”“ms 是被哪个包带进来的”：紧跟在英文名字后的虚词说明它就是被问的对象。
# 只靠“像不像包名”（连字符、作用域、数字）会漏掉 lodash、react 这类普通单词。
SUBJECT = re.compile(r'([A-Za-z0-9@][A-Za-z0-9@._/-]*)\s*(?:是怎么|是什么|是|的|有哪些|装了几|通过|在)')


def missing_entities(question, nodes):
    """问题点名的包名中，本快照没有声明的那些。

    候选来自两处：像包名的 token（带连字符、作用域、数字或紧跟 ``@版本``），
    以及语法上处于主语位置的 token（``lodash 的依赖路径``）。格式名、方法名与
    通用英文词在 ``NON_PACKAGE`` 里排除；大写开头的不动，避免把 React 组件名当成包名。
    """
    known = {(node.get('name') or '').strip().lower() for node in nodes}
    subjects = {raw.lower() for raw in SUBJECT.findall(question)}
    found = []
    for raw in PACKAGE_TOKEN.findall(question):
        if raw != raw.lower() or len(raw) < 2:
            continue
        token = raw.strip('.')
        if not token or token.isdigit() or token in known or token in NON_PACKAGE or VERSION_ONLY.fullmatch(token):
            continue
        if token.startswith(('ghsa-', 'cve-')):
            continue
        looks_like_package = ('-' in token or '/' in token or any(character.isdigit() for character in token)
                              or question.find(raw + '@') >= 0 or token in subjects)
        if looks_like_package and token not in found:
            found.append(token)
    return found


# 问题问的是“列一遍”而不是“解释一条”：列出全部位置、或汇总覆盖缺口。
LIST_OCCURRENCE = re.compile(r'安装位置和版本|有哪些安装位置|哪些安装位置|不要合并|几处安装|装了几处|安装了几|哪几处|版本分别')
PATH_ASK = re.compile(r'路径|引入')
COVERAGE_ASK = re.compile(r'覆盖情况|覆盖范围|清单覆盖|缺失关系|未知查询|多少组件|没查过|未查过|依赖图.{0,4}完整|图.{0,3}完整吗')
# 问“能不能证明可以上线”时，结论必须先给“不能”，再给证据，不能去描述某个组件。
CANNOT_PROVE = re.compile(r'(?:能|能否|可以)证明|安全上线|可以上线|能保证')


def install_rows(occurrences):
    """每处安装的名称、版本、位置；重复的位置只留一次，不同位置不合并。"""
    rows = []
    for doc in occurrences:
        title = (doc.get('title') or '').split(' 安装位置')[0].strip()
        name, _, version = title.rpartition(' ')
        ref = doc.get('ref') or ''
        location = ref.split(':', 1)[1] if ':' in ref else (doc.get('locator') or '')
        if not name:
            continue
        if any((row['name'], row['version'], row['location']) == (name, version, location) for row in rows):
            continue
        rows.append({'name': name, 'version': version, 'location': location, 'id': doc['id']})
    return rows


def parent_names(doc, limit=3):
    """安装位置片段里记录的直接父依赖，用来回答“被谁引入”。"""
    names = []
    for line in (doc.get('text') or '').splitlines():
        if not line.startswith('依赖关系：') or '→' not in line:
            continue
        left = line.split('→', 1)[0].replace('依赖关系：', '').strip()
        name = left.split(' [', 1)[0].rstrip('。')
        if name and name not in names:
            names.append(name)
    return names[:limit]


def question_rows(occurrences, question):
    """只保留问题点名那个组件的安装位置。

    检索会带回邻近组件的安装片段；不过滤就会把 chalk、merge-source-map 的位置
    算成 minimist 的安装处。问题里没点名时，退回排名最靠前的那个组件名。
    """
    rows = install_rows(occurrences)
    if not rows:
        return rows
    named = [r for r in rows if r['name'].lower() in question.lower()]
    first = rows[0]['name']
    return named or [r for r in rows if r['name'] == first]


def answer_card(state, question, column):
    """Only this column's selected evidence may back a card claim.

    Exact quote validation happens in ProjectQuery._links. Even a validated
    quote proves its source, not semantic correctness: expose that limitation.
    """
    selected = column['evidence']; lookup = {d['id']: d for d in selected}
    kinds = {}
    for doc in selected:
        kinds.setdefault(doc['kind'], []).append(doc)
    documents = kinds.get('project', []) + kinds.get('migration', [])
    coverage = kinds.get('coverage', [])
    scans = kinds.get('scan', []); advisories = kinds.get('advisory', [])
    occurrences = kinds.get('occurrence', [])
    paths = column['evidence_links']['paths']
    model_claims = [f for f in column['evidence_links']['facts']
                    if f['kind'] == 'model-claim' and f.get('evidence_ids') and
                    all(identifier in lookup for identifier in f['evidence_ids'])]
    wants_path = bool(re.search(r'路径|引入|依赖|位置|间接|直接|残留|带进|被谁|哪个包', question))
    wants_action = bool(re.search(r'升级|修复|迁移|替换|处理|方案|兼容|测试|验证', question))
    unresolved = missing_entities(question, state['graph']['nodes']) if ENTITY_INTENT.search(question) else []

    def ids(items):
        return list(dict.fromkeys(item['id'] for item in items))

    def row(text, evidence_ids=()):
        return {'text': text, 'evidence_ids': list(dict.fromkeys(evidence_ids))}

    path_ids = list(dict.fromkeys(identifier for path in paths for edge in path['edges']
                                 for identifier in edge['evidence_ids'] if identifier in lookup))
    rows = question_rows(occurrences, question)
    # “有哪些安装位置和版本”问的是清单事实，不是引入路径；不能因为句子里有“位置”就改答路径。
    lists_occurrences = bool(LIST_OCCURRENCE.search(question)) and not PATH_ASK.search(question)
    asks_coverage = bool(COVERAGE_ASK.search(question)) and bool(coverage)
    asks_proof = bool(CANNOT_PROVE.search(question)) and bool(coverage)
    if unresolved:
        # 问题点名了一个本快照没有声明的组件：给出明确的“未收录”，
        # 不要拿最近的一条证据顶上，那样会把别的组件当成被问对象。
        conclusion = row(f'当前清单中未收录组件「{unresolved[0]}」，本侧没有它的安装位置、依赖路径或漏洞查询记录。')
    elif not selected:
        conclusion = row('本侧没有检索到可引用的当前项目片段，暂时无法回答这个问题。')
    elif lists_occurrences and rows:
        shown = rows[:4]
        parts = [f"{r['version'] or '版本未记录'} 位于 {r['location'] or '位置未记录'}" for r in shown]
        tail = f"，另有 {len(rows) - len(shown)} 处未展开" if len(rows) > len(shown) else ''
        versions = {r['version'] for r in rows if r['version']}
        conclusion = row(f"{rows[0]['name']} 在当前清单里有 {len(rows)} 处安装，不同位置没有合并：" +
                         '；'.join(parts) + tail +
                         f"。共 {len(versions)} 个版本，运行时以实际被加载的那个位置为准。",
                         [r['id'] for r in shown])
    elif asks_coverage:
        numbers = state['coverage']
        codes = list(dict.fromkeys(i['code'] for i in numbers['issues']))
        detail = (f"，另有 {len(numbers['issues'])} 条清单问题（{'、'.join(codes[:3])}）" if codes else '')
        conclusion = row(f"当前清单共 {numbers['component_count']} 个组件，"
                         f"{numbers['checked_components']} 个已取得完整查询结论，"
                         f"{numbers['unknown_components']} 个仍未确定；"
                         f"依赖图{'完整' if numbers['graph_complete'] else '有缺口'}{detail}。"
                         '未知查询不能当作没有风险。', ids(coverage))
    elif asks_proof:
        conclusion = row('不能。当前清单与查询结果只覆盖组件与依赖声明，不含生产运行轨迹或实际攻击验证，'
                         '因此不能证明已通过业务测试，也不能据此判断可以安全上线。', ids(coverage))
    elif wants_action and documents:
        first = documents[0]
        conclusion = row('导入文档提供了处理线索：“' + _compact(first['text'], 180) +
                         '”。这些是文档记载，尚不能据此确认兼容、测试通过或修复成功。', [first['id']])
    elif wants_path and paths:
        located = ''
        if rows:
            located = (f"该组件在清单中有 {len(rows)} 处安装：" +
                       '、'.join(f"{r['location']}（{r['version']}）" for r in rows[:3]) + '。')
        conclusion = row(f'本侧取回的清单声明可连通 {len(paths)} 条代表性引入路径：' +
                         _compact(paths[0]['label'], 230) + '。' + located +
                         '这说明依赖关系，不代表运行时可利用性。',
                         path_ids + [r['id'] for r in rows[:3]])
    elif wants_path and rows:
        # 没有连成从根到组件的完整路径，但安装位置与直接父依赖是真实记录，先把可用部分答出来。
        target = rows[0]['name']
        parents = []
        for doc in occurrences:
            if not (doc.get('title') or '').startswith(target + ' '):
                continue
            parents += [name for name in parent_names(doc) if name not in parents]
        where = '、'.join(f"{r['location']}（{r['version']}）" for r in rows[:3])
        more = f" 等 {len(rows)} 处" if len(rows) > 3 else ''
        via = f"，直接父依赖包括 {'、'.join(parents[:3])}" if parents else ''
        conclusion = row(f'本侧没有连成从项目根到 {rows[0]["name"]} 的完整路径；清单记录了 {len(rows)} 处安装位置'
                         f'（{where}{more}）{via}。这说明它被这些包间接带入，'
                         '但链路在这里断开，不能确认具体是哪一条根路径。',
                         [r['id'] for r in rows[:3]])
    elif advisories:
        conclusion = row('本侧找到已保存的公告材料：' +
                         '、'.join(d.get('vulnerability') or d['title'] for d in advisories[:3]) +
                         '；是否影响本项目运行、如何处理，仍需结合适用条件与验证记录判断。', ids(advisories[:3]))
    elif scans:
        conclusion = row(_compact(scans[0]['text']) + ' 查询状态不等于修复验证结果。', ids(scans[:1]))
    elif documents:
        conclusion = row('导入文档记载：“' + _compact(documents[0]['text'], 180) +
                         '”。其内容真实性和项目适用性仍需核对。', ids(documents[:1]))
    elif occurrences:
        conclusion = row(_compact(occurrences[0]['text'].splitlines()[0]) +
                         ' 当前片段仅能说明清单中的组件记录，尚不足以得出问题所需的风险或处理结论。', ids(occurrences[:1]))
    else:
        conclusion = row(_compact(coverage[0]['text']) if coverage else '本侧材料尚不足以回答该问题。', ids(coverage[:1]))

    reasons = []
    prioritized = (documents if wants_action else []) + selected
    seen = set()
    for doc in ([] if unresolved else prioritized):
        if doc['id'] in seen:
            continue
        seen.add(doc['id'])
        if doc['kind'] in ('project', 'migration'):
            text = '导入文档记载（未验证）：' + _compact(doc['text'])
        elif doc['kind'] == 'advisory':
            text = '已保存公告 ' + doc.get('vulnerability', '') + '：' + _compact(doc['text'])
        else:
            text = _compact(doc['text'])
        reasons.append({'id': 'reason-' + doc['stable_key'], **row(text, [doc['id']])})
    generation = column['generation']
    if model_claims:
        conclusion = row(model_claims[0]['text'], model_claims[0]['evidence_ids'])
        reasons = [{'id': f['id'], **row(f['text'], f['evidence_ids'])} for f in model_claims] + reasons
    elif generation == 'model-assisted':
        generation = 'model-fallback'

    unknowns = [row('本次问答未运行项目测试或攻击验证，不能确认测试通过、兼容性或实际修复效果。')]
    if unresolved:
        unknowns.insert(0, row(f'「{unresolved[0]}」未出现在当前清单里，不等于它没有安装；'
                               '清单可能只覆盖部分依赖、被裁剪过，或包名写法不同。'))
        unknowns.append(row('未收录状态下不能给出该组件的路径、版本或漏洞结论。'))
    if not selected:
        unknowns.insert(0, row('没有取回片段不代表项目不存在证据或风险；可换用清单中的包名和精确版本再问。'))
    if wants_path and not paths:
        unknowns.append(row('本侧没有取回可从项目根连通的完整路径；缺失关系不能补造，也不代表该包没有被引入。', ids(occurrences)))
    if not scans and not advisories:
        unknowns.append(row('本侧未取回可用于核对的组件漏洞查询记录或公告；不能据此判断无漏洞。'))
    if coverage:
        if not state['coverage']['graph_complete']:
            unknowns.append(row('当前清单存在关系或身份缺口，无法保证路径与组件信息完整。', ids(coverage)))
        if state['coverage']['unknown_components']:
            unknowns.append(row(f"当前记录中有 {state['coverage']['unknown_components']} 个组件尚未取得完整查询结论。", ids(coverage)))
    if wants_action and not documents:
        unknowns.append(row('本侧没有取回适用的项目或迁移文档；不能据此推荐具体升级版本或断言处理方案可行。'))
    if documents:
        unknowns.append(row('导入文档由提供者声明，包含的建议或测试结论尚未由本系统独立验证。', ids(documents)))
    if column['generation'] == 'model-fallback':
        unknowns.append(row('本次模型解释未成功，答案卡保留离线取证结果。'))
    elif column['generation'] == 'model-assisted' and not model_claims:
        unknowns.append(row('模型输出没有可核对原文摘录的结论，答案卡改用离线取证结果。'))
    next_steps = []
    if paths:
        next_steps.append(row('打开路径与对应原文，核对组件位置和每条依赖声明。', path_ids))
    if advisories or scans:
        next_steps.append(row('核对查询时间、公告适用条件及修复边界，再选择待验证的处理方案。', ids(advisories + scans)))
    else:
        next_steps.append(row('补充当前精确版本的查询记录与公告，再核对风险判断。'))
    if documents:
        next_steps.append(row('核对导入文档对应的包与版本，并补充实际测试命令、输出和执行环境。', ids(documents)))
    else:
        next_steps.append(row('补充与当前包和精确版本绑定的项目说明或迁移文档，再以同一个问题对照回答变化。'))
    if unresolved:
        next_steps = [row('核对清单是否应当包含该组件，或改用清单里实际的包名与精确版本重新提问。')]
    return {**state['binding'], 'generation': generation, 'conclusion': conclusion,
            'reasons': reasons, 'unknowns': unknowns, 'next_steps': next_steps[:3],
            'unresolved_entities': unresolved,
            'note': '每个引用仅指向本侧当前项目片段；原文摘录核对与路径连通不等于结论语义已通过审核。'}
