import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('scorer', ROOT / 'scripts/score_answer_review.py')
scorer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scorer)


def load():
    results = json.loads((ROOT / 'evaluation/project-question-results.json').read_text(encoding='utf-8'))
    review = json.loads((ROOT / 'evaluation/answer-review.json').read_text(encoding='utf-8'))
    return results, review


def test_review_covers_every_question_once_and_uses_three_levels():
    results, review = load()
    ids = [item['id'] for item in review['items']]
    assert len(ids) == len(set(ids)) == len(results['results']) == 24
    assert set(ids) == {row['id'] for row in results['results']}
    for item in review['items']:
        assert item['conclusion'] in (0, 0.5, 1) and item['card'] in (0, 0.5, 1)
        assert item['note'].strip()


def test_scores_expand_to_every_method_column():
    results, review = load()
    rows = scorer.score(results, review)
    expected = sum(len(row['columns']) for row in results['results'])
    assert len(rows) == expected
    assert {row['method'] for row in rows} == {'bm25', 'bm25+graph'}


def test_accuracy_is_bounded_and_split_by_group():
    results, review = load()
    summary = scorer.summarize(scorer.score(results, review))
    assert {row['split'] for row in summary} == {'dev', 'validation'}
    for row in summary:
        assert 0 <= row['answer_accuracy'] <= 1 and 0 <= row['conclusion_accuracy'] <= 1
        assert row['referenced_questions'] <= row['question_count']
        assert row['answer_exact_correct'] <= row['question_count']
