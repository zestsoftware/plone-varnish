IMAGE ?= plone-varnish:test

# The collective.matomoaitracker release in the Dockerfile, and its sdist on PyPI.
MATOMOAITRACKER_VERSION := $(shell sed -n 's/^ARG MATOMOAITRACKER_VERSION=//p' Dockerfile)
matomoaitracker_vcl = curl -fsSL https://files.pythonhosted.org/packages/source/c/collective.matomoaitracker/collective_matomoaitracker-$(1).tar.gz \
	| tar xzOf - collective_matomoaitracker-$(1)/varnish/matomoaitracker.vcl

# The plone-csp-reporting release in the Dockerfile, and its VCL on GitHub.
CSP_REPORTING_VERSION := $(shell sed -n 's/^ARG CSP_REPORTING_VERSION=//p' Dockerfile)
csp_reporting_vcl = curl -fsSL https://raw.githubusercontent.com/zestsoftware/plone-csp-reporting/$(1)/vcl/csp-reporting.vcl

.PHONY: build test record record-formblock drive-classic release update-matomoaitracker check-matomoaitracker update-csp-reporting check-csp-reporting

build:
	docker build -t $(IMAGE) .

# varnishtest for the includes, and a compile of the default.vcl of both examples.
test: build
	docker run --rm -v "$(CURDIR)/tests:/tests:ro" -v "$(CURDIR)/tests/allow:/etc/varnish/allow:ro" --entrypoint varnishtest $(IMAGE) -b 64M -j4 $(addprefix /tests/,$(notdir $(wildcard tests/*.vtc)))
	for example in volto classic; do \
		echo "Compiling example/$$example/default.vcl"; \
		docker run --rm --add-host traefik:127.0.0.1 -v "$(CURDIR)/example/$$example/default.vcl:/etc/varnish/default.vcl:ro" --entrypoint sh $(IMAGE) \
			-c 'varnishd -C -f /etc/varnish/default.vcl > /dev/null 2> /tmp/vcc.log || { grep -v "^#" /tmp/vcc.log | tail -20; exit 1; }' || exit 1; \
	done
	@echo "All tests passed."

# tests/volto_traffic.vtc from a real Volto in Chromium (tests/record/README.md).
# Starts example/volto with a recorder before Varnish, and takes it down
# again, also when a step fails.
RECORD_COMPOSE = docker compose -f example/volto/docker-compose.yml -f tests/record/override.yml
record:
	cd tests/record && npm install --no-audit --no-fund --silent && npx playwright install chromium
	python3 tests/record/prepare.py
	$(RECORD_COMPOSE) up -d --build
	status=0; \
	for i in $$(seq 1 60); do \
		curl -fs -o /dev/null http://plone.localhost:8090/ && \
		curl -fs -o /dev/null -H 'Accept: application/json' http://plone.localhost:8090/++api++/ && break; \
		sleep 5; \
	done; \
	sleep 10; \
	$(RECORD_COMPOSE) exec -T backend python3 - < tests/record/pending_upgrades.py && \
	node tests/record/drive.js && \
	python3 tests/record/gen_vtc.py tests/record/out/requests.jsonl tests/record/out/steps.jsonl tests/volto_traffic.vtc || status=$$?; \
	$(RECORD_COMPOSE) down -v; \
	exit $$status

# tests/formblock_traffic.vtc: the same, for volto-form-block with
# collective.volto.formsupport (tests/record/formblock).
RECORD_FORMBLOCK_COMPOSE = $(RECORD_COMPOSE) -f tests/record/formblock/override.yml
record-formblock:
	cd tests/record && npm install --no-audit --no-fund --silent && npx playwright install chromium
	python3 tests/record/prepare.py
	$(RECORD_FORMBLOCK_COMPOSE) up -d --build
	status=0; \
	for i in $$(seq 1 60); do \
		curl -fs -o /dev/null http://plone.localhost:8090/ && \
		curl -fs -o /dev/null -H 'Accept: application/json' http://plone.localhost:8090/++api++/ && break; \
		sleep 5; \
	done; \
	sleep 10; \
	node tests/record/drive_formblock.js && \
	python3 tests/record/gen_vtc.py tests/record/out/requests.jsonl tests/record/out/steps.jsonl tests/formblock_traffic.vtc formblock_calls || status=$$?; \
	$(RECORD_FORMBLOCK_COMPOSE) down -v; \
	exit $$status

# Classic UI in Chromium through the rules of example/classic: every step of
# tests/record/drive_classic.js, none may fail or be blocked.  Results in
# tests/record/out/classic (drive.log, requests.log, waf.log).
CLASSIC_COMPOSE = docker compose -f example/classic/docker-compose.yml
drive-classic:
	cd tests/record && npm install --no-audit --no-fund --silent && npx playwright install chromium
	python3 tests/record/prepare.py
	rm -rf tests/record/out/classic && mkdir -p tests/record/out/classic
	$(CLASSIC_COMPOSE) up -d --build
	status=0; \
	for i in $$(seq 1 60); do \
		curl -fs -o /dev/null http://plone.localhost:8091/ && break; \
		sleep 5; \
	done; \
	sleep 5; \
	$(CLASSIC_COMPOSE) exec -T varnish sh -c 'varnishncsa -q "VCL_Log ~ \"^waf:\"" -F "%s %m %U%q waf=%{VCL_Log:waf}x" -w /tmp/waf.log -D'; \
	node tests/record/drive_classic.js tests/record/out/classic > tests/record/out/classic/drive.log 2>&1 || status=$$?; \
	cat tests/record/out/classic/drive.log; \
	sleep 2; \
	$(CLASSIC_COMPOSE) exec -T varnish cat /tmp/waf.log > tests/record/out/classic/waf.log; \
	$(CLASSIC_COMPOSE) down -v; \
	exit $$status

# vcl/matomoaitracker.vcl from a release of collective.matomoaitracker, unchanged:
# make update-matomoaitracker VERSION=1.0.0
update-matomoaitracker:
	@test -n "$(VERSION)" || { echo "Usage: make update-matomoaitracker VERSION=<release>"; exit 1; }
	$(call matomoaitracker_vcl,$(VERSION)) > vcl/matomoaitracker.vcl.new
	mv vcl/matomoaitracker.vcl.new vcl/matomoaitracker.vcl
	sed -i.bak 's/^ARG MATOMOAITRACKER_VERSION=.*/ARG MATOMOAITRACKER_VERSION=$(VERSION)/' Dockerfile && rm Dockerfile.bak

# vcl/matomoaitracker.vcl is the one of the release in the Dockerfile.
check-matomoaitracker:
	$(call matomoaitracker_vcl,$(MATOMOAITRACKER_VERSION)) | diff -u - vcl/matomoaitracker.vcl \
		&& echo "vcl/matomoaitracker.vcl is the one of collective.matomoaitracker $(MATOMOAITRACKER_VERSION)."

# vcl/csp-reporting.vcl from a release of plone-csp-reporting, unchanged:
# make update-csp-reporting VERSION=1.0.0
update-csp-reporting:
	@test -n "$(VERSION)" || { echo "Usage: make update-csp-reporting VERSION=<release>"; exit 1; }
	$(call csp_reporting_vcl,$(VERSION)) > vcl/csp-reporting.vcl.new
	mv vcl/csp-reporting.vcl.new vcl/csp-reporting.vcl
	sed -i.bak 's/^ARG CSP_REPORTING_VERSION=.*/ARG CSP_REPORTING_VERSION=$(VERSION)/' Dockerfile && rm Dockerfile.bak

# vcl/csp-reporting.vcl is the one of the release in the Dockerfile.
check-csp-reporting:
	$(call csp_reporting_vcl,$(CSP_REPORTING_VERSION)) | diff -u - vcl/csp-reporting.vcl \
		&& echo "vcl/csp-reporting.vcl is the one of plone-csp-reporting $(CSP_REPORTING_VERSION)."

# A release with zest.releaser, from an up to date main or support branch
# (1.4.x): the version from version.txt, CHANGES.md, a tag, back to
# development, push.  CI builds the image from the tag.
release:
	@git branch --show-current | grep -qxE 'main|[0-9]+\.[0-9]+\.x' || { echo "Release from main or a support branch such as 1.4.x."; exit 1; }
	git fetch origin
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse @{upstream})" || { echo "This branch is not the same as on GitHub: pull or push first."; exit 1; }
	@version="$$(sed 's/\.dev0$$//' version.txt)"; \
		git show HEAD:RELEASE_NOTES.md | grep -qF "## $$version, " \
		|| { echo "RELEASE_NOTES.md has no section for $$version: add and push it first."; exit 1; }
	uvx --from zest.releaser --with zestreleaser.towncrier fullrelease
