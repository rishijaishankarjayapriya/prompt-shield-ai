PY ?= python3
export PYTHONPATH := src

.PHONY: test demo benchmark serve docker clean
test:            ## offline unit tests (stdlib only, no keys)
	$(PY) -m unittest discover -s tests -v
demo:            ## CLI demo cases
	$(PY) -m prompt_shield demo
benchmark:       ## seed-dataset benchmark -> docs/BENCHMARK.md
	$(PY) -m prompt_shield benchmark --write docs/BENCHMARK.md
serve:           ## FastAPI service (needs: pip install -r requirements.txt)
	uvicorn app.main:app --reload --port 8000
docker:
	docker build -t prompt-shield-ai . && docker run --rm -p 8000:8000 prompt-shield-ai
clean:
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
