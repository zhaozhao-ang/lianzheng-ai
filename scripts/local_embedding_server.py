"""本地 OpenAI 兼容向量服务：离线提供真实语义 embedding，不需要 API Key。

用途：把 `LZ_EMBEDDING_BASE_URL` 指向本服务，即可让问答与评测脚本走到真实的
语义召回路径，而不是 TF-IDF 词项基线。默认只监听 127.0.0.1，不联网推理。

启动：
    .\.venv\Scripts\python.exe scripts\local_embedding_server.py --model-path .models\bge-small-zh\tree
"""
import argparse
import os

from fastapi import FastAPI, HTTPException
from fastembed import TextEmbedding
from pydantic import BaseModel


class EmbeddingRequest(BaseModel):
    model: str
    input: str | list[str]


def create_app(model_path, model_name='BAAI/bge-small-zh-v1.5'):
    engine = TextEmbedding(model_name, specific_model_path=model_path)
    app = FastAPI(title='lianzheng-local-embedding', docs_url=None, redoc_url=None)

    @app.get('/v1/models')
    def models():
        return {'object': 'list', 'data': [{'id': model_name, 'object': 'model'}]}

    @app.post('/v1/embeddings')
    def embeddings(request: EmbeddingRequest):
        texts = [request.input] if isinstance(request.input, str) else list(request.input)
        if not texts or not all(isinstance(text, str) and text.strip() for text in texts):
            raise HTTPException(status_code=400, detail='input 必须是非空字符串或字符串数组')
        vectors = [vector.tolist() for vector in engine.embed(texts)]
        return {'object': 'list', 'model': request.model,
                'data': [{'object': 'embedding', 'index': index, 'embedding': vector}
                         for index, vector in enumerate(vectors)],
                'usage': {'prompt_tokens': 0, 'total_tokens': 0}}

    return app


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model-path', default=os.getenv('LZ_LOCAL_EMBEDDING_PATH', '.models/bge-small-zh/tree'))
    parser.add_argument('--model-name', default='BAAI/bge-small-zh-v1.5')
    parser.add_argument('--port', type=int, default=8799)
    args = parser.parse_args()
    import uvicorn

    uvicorn.run(create_app(args.model_path, args.model_name), host='127.0.0.1', port=args.port, log_level='warning')
