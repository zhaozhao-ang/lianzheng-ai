"""留出题集的冻结与复核完整性检查；不重跑问答，避免测试依赖排序实现。"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(relative):
    return json.loads((ROOT / relative).read_text(encoding='utf-8'))


def test_heldout_fixture_is_frozen_and_unique():
    fixture = load('fixtures/heldout-questions.json')
    assert fixture['splits'] == ['heldout']
    projects = fixture['projects']
    assert len(projects) == 1 and projects[0]['split'] == 'heldout'
    tasks = projects[0]['tasks']
    assert len(tasks) == 12 and len({task['id'] for task in tasks}) == 12
    source = projects[0]['source']
    for path_key, hash_key in (('path', 'sha256'), ('license_path', 'license_sha256')):
        digest = hashlib.sha256((ROOT / source[path_key]).read_bytes()).hexdigest()
        assert digest == source[hash_key]


def test_heldout_review_covers_every_question():
    tasks = load('fixtures/heldout-questions.json')['projects'][0]['tasks']
    review = load('evaluation/heldout-review.json')
    assert [item['id'] for item in review['items']] == [task['id'] for task in tasks]
    assert all(item['conclusion'] in (0, 0.5, 1) and item['card'] in (0, 0.5, 1)
               for item in review['items'])
