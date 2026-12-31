.PHONY: test compile smoke

test:
	PYTHONPATH=. python3 -m unittest discover -s tests -v

compile:
	python3 -m compileall -q sentinelfoundry tests

smoke:
	PYTHONPATH=. python3 -m sentinelfoundry scan . --format json --output /tmp/sentinelfoundry-report.json --quiet
