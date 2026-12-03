"""把人工答案复核折算成准确率，输出可复核的 JSON 报告。

复核文件：evaluation/answer-review.json（逐题判定，1 / 0.5 / 0）
结果文件：evaluation/project-question-results.json（脚本自动生成，不手改）
输出文件：evaluation/project-question-accuracy.json

用法：python scripts/score_answer_review.py
"""
import argparse
import json
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parent.parent


def load(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def score(results, review):
    items = {item['id']: item for item in review['items']}
    rows = []
    seen = set()
    for row in results['results']:
        seen.add(row['id'])
        if row['id'] not in items:
            raise SystemExit(f'复核文件缺少题目 {row["id"]} 的判定')
        verdict = items[row['id']]
        for column in row['columns']:
            rows.append({'id': row['id'], 'split': row['split'], 'type': row['type'], 'method': column['method'],
                         'scored_reference': bool(column['reference_evidence']['total']),
                         'conclusion_score': verdict['conclusion'], 'card_score': verdict['card'],
                         'note': verdict['note']})
    extra = set(items) - seen
    if extra:
        raise SystemExit(f'复核文件包含结果中不存在的题目: {sorted(extra)}')
    return rows


def summarize(rows, splits=('dev', 'validation')):
    summary = []
    for split in splits:
        for method in dict.fromkeys(row['method'] for row in rows):
            group = [r for r in rows if r['split'] == split and r['method'] == method]
            if not group:
                continue
            referenced = [r for r in group if r['scored_reference']]
            summary.append({'split': split, 'method': method, 'question_count': len(group),
                            'referenced_questions': len(referenced),
                            'answer_accuracy': round(mean(r['card_score'] for r in group), 4),
                            'conclusion_accuracy': round(mean(r['conclusion_score'] for r in group), 4),
                            'answer_exact_correct': sum(r['card_score'] == 1 for r in group),
                            'conclusion_exact_correct': sum(r['conclusion_score'] == 1 for r in group),
                            'referenced_answer_accuracy': round(mean(r['card_score'] for r in referenced), 4) if referenced else None,
                            'referenced_conclusion_accuracy': round(mean(r['conclusion_score'] for r in referenced), 4) if referenced else None})
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--results', type=Path, default=ROOT / 'evaluation/project-question-results.json')
    parser.add_argument('--review', type=Path, default=ROOT / 'evaluation/answer-review.json')
    parser.add_argument('--output', type=Path, default=ROOT / 'evaluation/project-question-accuracy.json')
    parser.add_argument('--splits', default='dev,validation',
                        help='逗号分隔的数据分组；留出题集用 heldout')
    args = parser.parse_args()
    results = load(args.results)
    review = load(args.review)
    rows = score(results, review)
    summary = summarize(rows, tuple(s.strip() for s in args.splits.split(',') if s.strip()))
    report = {'kind': 'answer-accuracy-from-single-annotator-review', 'release': results['release'],
              'source_results': args.results.name, 'review_file': args.review.name,
              'fixture_sha256': results.get('fixture_sha256'),
              'reviewer': review['reviewer'], 'independence': review['independence'],
              'rubric': review['rubric'],
              'limitations': ['单一标注者判定，未经第二人独立复核，也未计算标注者间一致性。',
                              '答案卡为规则模板与证据片段拼装，不调用聊天模型；本指标衡量模板是否回答问题，不是模型正确率。',
                              'conclusion_accuracy 只看界面首屏结论，answer_accuracy 看整张答案卡（结论 + 依据 + 未确认 + 下一步）。',
                              '1 / 0.5 / 0 为三档计分，0.5 含“只答一部分”与“明确声明材料不足但给出片段”两种情形，需结合逐题 note 阅读。',
                              '未覆盖答案是否易读、是否误导、引用是否语义支持；这些仍需人工语义复核。'],
              'summary': summary, 'rows': rows}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    for row in summary:
        print(f"{row['split']:11} {row['method']:14} n={row['question_count']:2} "
              f"答案卡={row['answer_accuracy']:.3f} 结论={row['conclusion_accuracy']:.3f} "
              f"（有参考 n={row['referenced_questions']}: {row['referenced_answer_accuracy']:.3f} / {row['referenced_conclusion_accuracy']:.3f}）")
    print(f'written {args.output}')


if __name__ == '__main__':
    main()
