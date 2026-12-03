import importlib.util
import json
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('benchmark', ROOT / 'scripts/benchmark.py')
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


def fake_client(monkeypatch):
    original = httpx.Client

    def handler(request):
        data = json.loads(request.content)['input']
        return httpx.Response(200, json={'data': [{'index': i, 'embedding': [1.0, float(len(text))]}
                                                  for i, text in enumerate(data)]})

    monkeypatch.setattr(httpx, 'Client', lambda **kwargs: original(transport=httpx.MockTransport(handler), **kwargs))


def test_embeddings_flag_adds_only_the_semantic_column(monkeypatch):
    monkeypatch.setenv('LZ_EMBEDDING_BASE_URL', 'https://provider.invalid/v1')
    monkeypatch.setenv('LZ_EMBEDDING_MODEL', 'fake-zh')
    fake_client(monkeypatch)
    report = benchmark.run(ROOT / 'evaluation/benchmark-fixture.json', 'dev', 5, use_embeddings=True)
    methods = {row['method'] for row in report['results'] if row['task'] == 'retrieval'}
    assert methods == {'bm25', 'tfidf-cosine', 'bm25+graph-paths', 'bm25+embedding-rrf'}
    assert report['embedding_api_calls'] > 0
    assert report['embedding']['model'] == 'fake-zh'
    assert any('语义召回' in line for line in report['limitations'])
    assert not any('未开启真实语义向量评测' in line for line in report['limitations'])


def test_embeddings_flag_without_configuration_stays_lexical(monkeypatch):
    monkeypatch.delenv('LZ_EMBEDDING_BASE_URL', raising=False)
    monkeypatch.delenv('LZ_EMBEDDING_MODEL', raising=False)
    report = benchmark.run(ROOT / 'evaluation/benchmark-fixture.json', 'dev', 5, use_embeddings=True)
    methods = {row['method'] for row in report['results'] if row['task'] == 'retrieval'}
    assert methods == {'bm25', 'tfidf-cosine', 'bm25+graph-paths'}
    assert report['embedding_api_calls'] == 0 and report['embedding'] is None


def test_semantic_column_keeps_lexical_results_untouched(monkeypatch):
    monkeypatch.delenv('LZ_EMBEDDING_BASE_URL', raising=False)
    monkeypatch.delenv('LZ_EMBEDDING_MODEL', raising=False)
    plain = benchmark.run(ROOT / 'evaluation/benchmark-fixture.json', 'dev', 3)
    monkeypatch.setenv('LZ_EMBEDDING_BASE_URL', 'https://provider.invalid/v1')
    monkeypatch.setenv('LZ_EMBEDDING_MODEL', 'fake-zh')
    fake_client(monkeypatch)
    with_vectors = benchmark.run(ROOT / 'evaluation/benchmark-fixture.json', 'dev', 3, use_embeddings=True)
    lexical = lambda report: {row['id']: row['retrieved_ids'] for row in report['results']
                              if row['task'] == 'retrieval' and row['method'] != 'bm25+embedding-rrf'}
    assert lexical(plain) == lexical(with_vectors)
