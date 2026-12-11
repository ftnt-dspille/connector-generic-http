# make ci runs the same commands as .github/workflows/tests.yml.
# Needs the dev deps installed (pip install -r requirements-dev.txt); ruff comes from there, pinned to 0.17.6.
.PHONY: ci hooks

ci:
	ruff check
	ln -sfn generic-http generic_http; mypy generic_http; s=$$?; rm -f generic_http; exit $$s
	pytest -v

# Point git at the tracked .githooks/ directory (pre-push runs make ci).
hooks:
	git config core.hooksPath .githooks
