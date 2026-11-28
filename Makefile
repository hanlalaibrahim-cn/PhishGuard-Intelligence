.PHONY: install run test lint-check
install:
	python -m pip install -r requirements.txt
run:
	uvicorn phishguard.api.main:app --reload
test:
	pytest -q
lint-check:
	python -m compileall -q phishguard scripts
