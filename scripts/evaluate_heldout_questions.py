"""独立留出题集评测：一个此前未参与调试的真实项目，题目在首次运行前冻结。

题目与参考见 --fixture 指定的 JSON（heldout-questions.json、heldout2-questions.json）。
运行后不再改措辞与参考标注。无模型、无网络、不碰主数据库。
"""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from lianzheng.project_query import ProjectContextChanged, ProjectQuery
from lianzheng.service import Service
from lianzheng.store import now
from lianzheng.task_compare import EVIDENCE_BYTES, K, METHODS

from evaluate_project_questions import (_blocked, checked_file, frozen, protocol_checks,
                                        render_html, score_references)


def load_fixture(path=ROOT / 'fixtures/heldout-questions.json', root=ROOT):
    fixture = json.loads(path.read_bytes())
    projects = fixture['projects']
    if len(projects) != 1:
        raise ValueError('Expected one heldout project')
    split = projects[0]['split']
    if fixture.get('splits') != [split]:
        raise ValueError('Fixture split and project split disagree')
    tasks = projects[0]['tasks']
    ids = [task['id'] for task in tasks]
    if len(tasks) < 8 or len(set(ids)) != len(tasks):
        raise ValueError('Expected at least 8 unique questions')
    for project in projects:
        source = project['source']
        checked_file(root, source['path'], source['sha256'])
        checked_file(root, source['license_path'], source['license_sha256'])
    return fixture


def evaluate(fixture, root=ROOT):
    import httpx
    import urllib.request
    rows = []; workflow = []; project_rows = []
    with tempfile.TemporaryDirectory(prefix='lianzheng-heldout-eval-') as folder, ExitStack() as stack:
        stack.enter_context(patch.object(httpx.Client, 'request', _blocked))
        stack.enter_context(patch.object(httpx.AsyncClient, 'request', _blocked))
        stack.enter_context(patch.object(urllib.request, 'urlopen', _blocked))
        service = Service(Path(folder) / 'isolated.sqlite3', root / 'fixtures')
        stack.enter_context(patch.object(service.models, 'current', _blocked))
        query = ProjectQuery(service)
        for project in fixture['projects']:
            source = project['source']
            split = project['split']
            raw = json.loads(checked_file(root, source['path'], source['sha256']))
            imported = service.import_lockfile(raw, project=source['repository'], label='Heldout evaluation input')
            identifier = imported['snapshot']['id']
            ctx = query.context(identifier); graph = service.store.get(identifier)['graph']
            project_rows.append({'id': project['id'], 'split': project['split'], 'source': source,
                                 'coverage': ctx['coverage'],
                                 'supplement_origin': 'synthetic evaluation requirement, not upstream testimony'})
            for task in project['tasks']:
                baseline = None
                if task['supplement']:
                    before_hash = ctx['source']['context_sha256']
                    baseline = query.ask(identifier, task['question'], before_hash, use_model=False)
                    service.import_document(identifier, task['supplement'])
                    ctx = query.context(identifier)
                    try:
                        query.ask(identifier, task['question'], before_hash, use_model=False)
                        rejected = False
                    except ProjectContextChanged:
                        rejected = True
                    workflow.append({'project_id': project['id'],
                                     'check': 'old-context-rejected-after-supplement', 'passed': rejected})
                result = query.ask(identifier, task['question'], ctx['source']['context_sha256'], use_model=False)
                checks = protocol_checks(result, identifier, ctx['source']['context_sha256'], graph)
                columns = []
                for column in result['columns']:
                    evidence = column['evidence']
                    score = score_references(task['references'], evidence)
                    columns.append({'method': column['id'], 'reference_evidence': score,
                                    'evidence_bytes': column['metrics']['evidence_bytes'],
                                    'retrieval_ms': column['metrics']['retrieval_ms'],
                                    'selected': [{k: d.get(k) for k in (
                                        'id', 'stable_key', 'kind', 'ref', 'source', 'title', 'locator',
                                        'source_sha256', 'content_sha256', 'source_excerpt',
                                        'source_excerpt_kind', 'source_excerpt_truncated')} for d in evidence],
                                    'answer_card': column['answer_card'],
                                    'connected_paths': frozen(column['evidence_links']['paths']),
                                    'semantic_correctness': None, 'citation_semantic_support': None,
                                    'human_review': {'status': 'pending', 'reviewer': None, 'note': None}})
                if baseline:
                    old = {d['stable_key'] for col in baseline['columns'] for d in col['evidence']}
                    new = {d['stable_key'] for col in result['columns'] for d in col['evidence']}
                    workflow.append({'project_id': project['id'], 'check': 'supplement-context-changed',
                                     'passed': baseline['source']['context_sha256'] != result['source']['context_sha256'],
                                     'added_selected_items': len(new - old),
                                     'no_longer_selected_items': len(old - new),
                                     'meaning': 'selection-set difference; not causal or semantic answer improvement'})
                rows.append({'id': task['id'], 'project_id': project['id'], 'split': project['split'],
                             'type': task['type'], 'question': task['question'], 'references': task['references'],
                             'source': frozen(result['source']), 'protocol_checks': checks, 'columns': columns})
    summaries = []
    for method in METHODS:
        scores = [col['reference_evidence'] for row in rows for col in row['columns'] if col['method'] == method]
        total = sum(s['total'] for s in scores); found = sum(s['found'] for s in scores)
        summaries.append({'split': split, 'method': method, 'question_count': len(scores),
                          'scored_questions': sum(s['total'] > 0 for s in scores),
                          'reference_found': found, 'reference_total': total,
                          'micro_reference_coverage': found / total if total else None,
                          'answer_accuracy': None, 'semantic_support': None})
    checks = [v for row in rows for v in row['protocol_checks'].values()] + [r['passed'] for r in workflow]
    return {'release': '0.12.0', 'generated_at': now(), 'kind': split + '-project-offline-retrieval-evaluation',
            'question_count': len(rows), 'project_count': len(project_rows), 'split': split,
            'model_calls': 0, 'network_calls': 0, 'dependency_scripts_executed': False,
            'passed': sum(checks), 'total': len(checks),
            'limitations': fixture['limitations'] + [
                '自动通过数仅表示协议与隔离检查，不是答案准确率。',
                '在临时数据库运行；导出已移除临时来源链接，复核请使用 projects.source 内的冻结文件路径和固定提交链接。',
                '两侧共享候选语料和路径后处理，只比较 BM25 与 BM25 加图优先排序。',
                '引用覆盖不等于语义支持；路径合法不等于覆盖全部依赖，真实模型问答未运行。'],
            'projects': project_rows, 'summary': summaries, 'workflow_checks': workflow, 'results': rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, default=ROOT / 'fixtures/heldout-questions.json')
    parser.add_argument('--output', type=Path, default=ROOT / 'evaluation/heldout-question-results.json')
    args = parser.parse_args()
    path = args.fixture
    report = evaluate(load_fixture(path))
    report['fixture_sha256'] = hashlib.sha256(path.read_bytes()).hexdigest()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    args.output.with_suffix('.html').write_text(render_html(report), encoding='utf-8')
    print(json.dumps({k: report[k] for k in ('question_count', 'project_count', 'passed', 'total', 'summary')},
                     ensure_ascii=False))
    return 0 if report['passed'] == report['total'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
