# ansible-test requires the collection to live in
#   .../ansible_collections/<namespace>/<name>/
# These targets copy the tracked (and new, non-ignored) files into such a tree
# and run the tools there, so the repository can be cloned anywhere. The tree
# must live OUTSIDE this Git repository: ansible-test lists files with git, and
# would not see a copy placed in an ignored directory such as .tmp/.

NAMESPACE := $(shell sed -n 's/^namespace: *//p' galaxy.yml)
NAME      := $(shell sed -n 's/^name: *//p' galaxy.yml)
VERSION   := $(shell sed -n 's/^version: *//p' galaxy.yml)
TEST_ROOT ?= $(or $(TMPDIR),/tmp)/ansible-test-$(NAMESPACE)-$(NAME)
COLL_DIR  := $(TEST_ROOT)/ansible_collections/$(NAMESPACE)/$(NAME)

# Use "--docker default" (recommended) or e.g. "--venv --requirements --python 3.13".
ANSIBLE_TEST_OPTS ?= --docker default

.PHONY: help sync sanity units integration lint changelog-lint changelog build clean

help:
	@echo "make sanity | units | integration | lint | changelog-lint | build | clean"

sync:
	rm -rf $(COLL_DIR)
	mkdir -p $(COLL_DIR)
	git ls-files -co --exclude-standard -z | tar --null -T - -cf - | tar -xf - -C $(COLL_DIR)

sanity: sync
	cd $(COLL_DIR) && ansible-test sanity $(ANSIBLE_TEST_OPTS) -v

units: sync
	cd $(COLL_DIR) && ansible-test units $(ANSIBLE_TEST_OPTS) -v

# Integration tests talk to a REAL OPNsense instance (OPNSENSE_* variables).
integration: sync
	cd $(COLL_DIR) && ansible-test integration $(ANSIBLE_TEST_OPTS) -v

lint:
	yamllint .
	ansible-lint

changelog-lint:
	antsibull-changelog lint

changelog:
	antsibull-changelog release

build:
	ansible-galaxy collection build --force --output-path .tmp/dist

clean:
	rm -rf .tmp tests/output $(TEST_ROOT)
