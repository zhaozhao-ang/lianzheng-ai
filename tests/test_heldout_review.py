"""留出题集的冻结与复核完整性检查；不重跑问答，避免测试依赖排序实现。"""
import hashlib
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

FIXTURES = [
    ('fixtures/heldout-questions.json', 'evaluation/heldout-review.json'),
    ('fixtures/heldout2-questions.json', 'evaluation/heldout2-review.json'),
    ('fixtures/heldout3-questions.json', 'evaluation/heldout3-review.json'),
]


def load(relative):
    return json.loads((ROOT / relative).read_text(encoding='utf-8'))


@pytest.mark.parametrize('fixture_path,review_path', FIXTURES)
def test_heldout_fixture_is_frozen_and_unique(fixture_path, review_path):
    fixture = load(fixture_path)
    projects = fixture['projects']
    assert len(projects) == 1
    split = projects[0]['split']
    assert fixture['splits'] == [split]
    tasks = projects[0]['tasks']
    assert len(tasks) >= 8 and len({task['id'] for task in tasks}) == len(tasks)
    source = projects[0]['source']
    for path_key, hash_key in (('path', 'sha256'), ('license_path', 'license_sha256')):
        digest = hashlib.sha256((ROOT / source[path_key]).read_bytes()).hexdigest()
        assert digest == source[hash_key]
    review = load(review_path)
    assert [item['id'] for item in review['items']] == [task['id'] for task in tasks]
    assert all(item['conclusion'] in (0, 0.5, 1) and item['card'] in (0, 0.5, 1)
               for item in review['items'])
