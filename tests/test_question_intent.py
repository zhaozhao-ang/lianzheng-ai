import pytest

from lianzheng.question_intent import classify, classify_all, missing_packages


@pytest.mark.parametrize('question, expected', [
    ('minimist 有哪些安装位置和版本？不要合并。', 'list'),
    ('statuses 在清单里装了几处，版本分别是什么？', 'list'),
    ('type-fest 在清单里出现了几次，分别是哪些版本？', 'list'),
    ('debug 的漏洞查询状态是什么？未知能当成没有风险吗？', 'scan'),
    ('axios 的漏洞扫描结果怎么样？', 'scan'),
    ('ms 是被哪个包带进来的？', 'path'),
    ('prettier 的引入路径是什么？', 'path'),
    ('koa-compose 装在哪里？它是被谁引入的？', 'path'),
    ('当前项目依赖清单的覆盖情况怎么样？还有多少组件没查过漏洞？', 'coverage'),
    ('这份清单还有多少组件没有漏洞查询结果？依赖关系完整吗？', 'coverage'),
    ('仅凭当前清单能证明这个项目可以安全上线吗？', 'boundary'),
    ('minimist 升级有哪些项目检查要求？', 'action'),
    ('这条依赖说明了什么？', 'fallback'),
])
def test_classify_maps_question_shape(question, expected):
    assert classify(question)[0] == expected


def test_compound_question_keeps_every_intent():
    intents = {name for name, _ in classify_all('minimist 的依赖路径、查询证据和处理方案是什么？')}
    assert {'path', 'action'} <= intents


def test_missing_packages_finds_plain_subject_words():
    nodes = [{'name': 'minimist'}, {'name': 'debug'}]
    assert missing_packages('lodash 的依赖路径在哪里？', nodes) == ['lodash']
    assert missing_packages('ms 是被哪个包带进来的？', nodes) == ['ms']
    assert missing_packages('axios 的依赖路径在哪里？', nodes) == ['axios']


def test_missing_packages_ignores_format_names_and_capitals():
    nodes = [{'name': 'minimist'}]
    assert missing_packages('BM25 的依赖路径是什么？', nodes) == []
    assert missing_packages('package-lock.json 里有什么？', nodes) == []
    assert missing_packages('React 的依赖路径是什么？', nodes) == []
    assert missing_packages('graph 的依赖路径是什么？', nodes) == []


def test_missing_packages_keeps_known_packages_out():
    nodes = [{'name': 'minimist'}, {'name': 'debug'}]
    assert missing_packages('minimist 和 debug 的依赖路径是什么？', nodes) == []


def test_coverage_question_promotes_coverage_document():
    from lianzheng.task_compare import rank

    documents = [{'id': 'coverage', 'title': '项目覆盖与未知查询边界',
                  'text': '全局汇总：依赖图完整性与尚未完成查询的组件数。'}]
    documents += [{'id': f'occurrence-{index}', 'title': f'组件 {index} 安装位置与依赖关系',
                   'text': '组件依赖关系完整吗？还有多少组件没有查询结论？'} for index in range(12)]
    ranked = rank('这份锁文件的依赖关系完整吗？还有多少组件没有查询结论？', documents, {}, 'bm25')
    assert ranked[0] == 'coverage'
