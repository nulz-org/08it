SHELL := /bin/sh
.DEFAULT_GOAL := help

UV ?= uv
PYTHON ?= $(UV) run python
PYTEST ?= $(UV) run pytest
PYTEST_JOBS ?= 4
DOCKER_CONTEXT ?= $(if $(filter Darwin,$(shell uname -s)),desktop-linux,default)
GRAPH_DOCKER_CONTEXT := $(if $(filter command line,$(origin DOCKER_CONTEXT)),$(DOCKER_CONTEXT),$(if $(filter undefined,$(origin NULZ08IT_MEMGRAPH_DOCKER_CONTEXT)),$(DOCKER_CONTEXT),$(NULZ08IT_MEMGRAPH_DOCKER_CONTEXT)))
APP ?=
CONFIG ?=
OUTPUT ?= work/out
BLOBS ?=
IMAGE ?= work/out/APP0001
PORT ?=
USB ?=
BOT_USB_TREE ?= $(OUTPUT)/bot-usb-install

.PHONY: help setup hooks-install check lint format-check typecheck deptry vulture
.PHONY: actionlint shellcheck tombi file-limits
.PHONY: test test-fast test-full test-changed verify
.PHONY: graph-up graph-lab-up graph-down graph-status graph-stop-idle graph-preflight graph-sync
.PHONY: assemble build build-bot-usb verify-bot-usb write-bot-usb config-build package-blobs dump install flash panel screenshot demo-gif

help:
	@printf '%s\n' \
		'Usage: make <target> [VARIABLE=value]' \
		'' \
		'Targets:' \
		'  help                Show this help.' \
		'  setup               Sync the locked uv Python environment.' \
		'  hooks-install       Install local pre-commit git hooks via uv.' \
		'  install             One-command USB CDC install (backup -> patch -> delta flash).' \
		'  dump                Universal strictly read-only USB CDC APP.BIN backup (any 08IT build).' \
		'  assemble            Assemble SH-4 modules via Ghidra (developers).' \
		'  build               Build patched APP0001 and USB update tree.' \
		'  build-bot-usb       Build APP0001 plus cold-boot BOT FAT32 USB install and rollback trees.' \
		'  verify-bot-usb      Verify a cold-boot BOT USB tree or mounted USB drive offline.' \
		'  write-bot-usb       Copy a verified cold-boot BOT USB tree onto USB=/Volumes/... with readback check.' \
		'  config-build        Compile a TOML MFD config into binary MFDC.' \
		'  package-blobs       Package prebuilt SH-4 blobs ZIP for Ghidra-free installs.' \
		'  flash               Flash a built APP0001 over USB CDC serial.' \
		'  panel               Launch the desktop 08IT bench control panel.' \
		'  screenshot          Capture an 800x480 PNG screenshot over USB CDC serial.' \
		'  demo-gif            Record the 6-screen live showcase GIF (docs/assets/demo.gif).' \
		'  check               Run all parallel offline static analysis, syntax, and single-source checks.' \
		'  lint                Run ruff check across the repository.' \
		'  format-check        Run ruff format --check across the repository.' \
		'  typecheck           Run strict ty check across tools/ and tests/.' \
		'  deptry              Run deptry dependency hygiene checks.' \
		'  vulture             Run vulture dead-code checks.' \
		'  actionlint          Lint GitHub Actions workflows.' \
		'  shellcheck          Lint tracked shell scripts.' \
		'  tombi               Lint tracked TOML files offline with tombi.' \
		'  file-limits         Check physical Python file line limits from [tool.file_limits].' \
		'  test-fast           Run fast pytest tests (excluding slow and graph markers).' \
		'  test                Alias for test-fast.' \
		'  test-full           Run the complete offline pytest suite with xdist.' \
		'  test-changed        Run fast tests selected by tools/test-map.toml for changed paths.' \
		'  verify              Run check and test-full in sequence.' \
		'  graph-up            Start nulz08it-memgraph-mage, wait for Bolt, and arm idle auto-stop.' \
		'  graph-lab-up        Start Memgraph + opt-in Lab UI (--profile lab) without idle auto-stop.' \
		'  graph-down          Stop and remove the project-scoped Memgraph stack (including Lab).' \
		'  graph-status        Print JSON status for Memgraph, Bolt readiness, idle age, and watchdog.' \
		'  graph-stop-idle     Stop nulz08it-memgraph-mage cleanly if idle timeout has elapsed.' \
		'  graph-preflight     Run Memgraph dry-run preflight for every locked program.' \
		'  graph-sync          Replace and audit live Memgraph projections for every locked program.' \
		'' \
		'Variables:' \
		'  UV, PYTHON, PYTEST  Python entry points (default: uv, uv run python, uv run pytest).' \
		'  PYTEST_JOBS         Worker count for make test-full (default: 4).' \
		'  APP                 Path to stock APP.BIN (optional for make install).' \
		'  CONFIG              Path to TOML MFD config (default: configs/custom-mfd.toml).' \
		'  BLOBS               Path to prebuilt SH-4 blobs ZIP or directory (skips Ghidra).' \
		'  OUTPUT              Output directory or file path (default: work/out).' \
		'  IMAGE               Target APP0001 image for make flash (default: work/out/APP0001).' \
		'  PORT                Serial device path (default: auto-detect VID:PID 04A4:0083).' \
		'  USB                 Mounted FAT32 USB drive path for make write-bot-usb / verify-bot-usb.' \
		'  BOT_USB_TREE        Cold-boot BOT USB tree path (default: work/out/bot-usb-install).' \
		'  DOCKER_CONTEXT      Docker context for Memgraph Compose (default: desktop-linux).' \
		'  GHIDRA_HOME, GHIDRA_JAVA_HOME  Ghidra and JDK >= 21 roots; unset paths use Homebrew.'

setup:
	$(UV) sync --frozen

hooks-install:
	$(UV) run pre-commit install

check:
	$(PYTHON) tools/run_checks.py --python "$(PYTHON)"

lint:
	$(UV) run ruff check .

format-check:
	$(UV) run ruff format --check .

typecheck:
	$(UV) run ty check

deptry:
	$(UV) run deptry .

vulture:
	$(UV) run vulture

actionlint:
	$(UV) run actionlint

shellcheck:
	@bash -euo pipefail -c ' \
		git rev-parse --is-inside-work-tree >/dev/null; \
		while IFS= read -r -d "" f; do \
			[ -f "$$f" ] || continue; \
			"$$@" -- "$$f" || exit 1; \
		done < <(git ls-files -z --cached --others --exclude-standard -- "*.sh") \
	' _ $(UV) run shellcheck

tombi:
	$(UV) run tombi lint --offline --error-on-warnings

file-limits:
	$(PYTHON) tools/run_checks.py --file-limits

test-fast:
	$(PYTEST) -q -m "not slow and not graph"

test: test-fast

test-full:
	$(PYTEST) -q -n $(PYTEST_JOBS) --dist loadgroup -m "not graph"

test-changed:
	$(PYTHON) tools/changed_tests.py --pytest "$(PYTEST)" --make "$(MAKE)"

verify:
	+$(MAKE) check
	+$(MAKE) test-full

graph-up:
	$(PYTHON) tools/memgraph/lifecycle.py up --docker-context "$(GRAPH_DOCKER_CONTEXT)"

graph-lab-up:
	$(PYTHON) tools/memgraph/lifecycle.py up --with-lab --no-watchdog --docker-context "$(GRAPH_DOCKER_CONTEXT)"

graph-down:
	docker $(if $(strip $(GRAPH_DOCKER_CONTEXT)),--context "$(GRAPH_DOCKER_CONTEXT)",) compose -f tools/memgraph/docker-compose.yml --profile lab down

graph-status:
	$(PYTHON) tools/memgraph/lifecycle.py status --docker-context "$(GRAPH_DOCKER_CONTEXT)"

graph-stop-idle:
	$(PYTHON) tools/memgraph/lifecycle.py stop-if-idle --docker-context "$(GRAPH_DOCKER_CONTEXT)"

graph-preflight:
	@for id in $$($(PYTHON) -c 'from tools.run_checks import locked_program_ids; print(" ".join(locked_program_ids()))'); do \
		$(PYTHON) tools/memgraph/ingest.py "$$id" --dry-run || exit 1; \
	done

graph-sync:
	@for id in $$($(PYTHON) -c 'from tools.run_checks import locked_program_ids; print(" ".join(locked_program_ids()))'); do \
		NULZ08IT_MEMGRAPH_DOCKER_CONTEXT="$(GRAPH_DOCKER_CONTEXT)" $(PYTHON) tools/memgraph/ingest.py "$$id" || exit 1; \
	done

assemble:
	$(PYTHON) tools/build_firmware.py --assemble $(if $(strip $(APP)),--app "$(APP)",)

build:
	@test -n "$(strip $(APP))" || { printf '%s\n' 'APP=path/to/APP.BIN is required' >&2; exit 2; }
	$(PYTHON) tools/build_firmware.py --build --app "$(APP)" --output "$(OUTPUT)" \
		$(if $(strip $(CONFIG)),--config "$(CONFIG)",) \
		$(if $(strip $(BLOBS)),--blobs-dir "$(BLOBS)",)

build-bot-usb:
	@test -n "$(strip $(APP))" || { printf '%s\n' 'APP=path/to/APP.BIN is required' >&2; exit 2; }
	$(PYTHON) tools/build_firmware.py --build --bot-usb --app "$(APP)" --output "$(OUTPUT)" \
		$(if $(strip $(CONFIG)),--config "$(CONFIG)",) \
		$(if $(strip $(BLOBS)),--blobs-dir "$(BLOBS)",)

verify-bot-usb:
	$(PYTHON) tools/build_firmware.py --verify-bot-usb "$(if $(strip $(USB)),$(USB),$(BOT_USB_TREE))" $(if $(strip $(USB)),--volume,)

write-bot-usb:
	@test -n "$(strip $(USB))" || { printf '%s\n' 'USB=/path/to/mounted/fat32/drive is required' >&2; exit 2; }
	$(PYTHON) tools/build_firmware.py --write-bot-usb "$(USB)" --bot-usb-tree "$(BOT_USB_TREE)"

config-build:
	$(PYTHON) tools/build_firmware.py --config-only \
		$(if $(strip $(CONFIG)),--config "$(CONFIG)",) \
		--output "$(if $(filter work/out,$(OUTPUT)),work/out/config.bin,$(OUTPUT))"

package-blobs:
	$(PYTHON) tools/build_firmware.py --package-blobs "$(if $(filter work/out,$(OUTPUT)),work/out/sh4-blobs.zip,$(OUTPUT))"

dump:
	$(PYTHON) tools/bench_dump.py \
		$(if $(strip $(PORT)),--port "$(PORT)",) \
		$(if $(strip $(BLOBS)),--blobs-dir "$(BLOBS)",)

install:
	$(PYTHON) tools/install.py \
		$(if $(strip $(PORT)),--port "$(PORT)",) \
		$(if $(strip $(APP)),--app "$(APP)",) \
		$(if $(strip $(CONFIG)),--config "$(CONFIG)",) \
		$(if $(strip $(BLOBS)),--blobs-dir "$(BLOBS)",)

flash:
	$(PYTHON) tools/bench_serial_flash.py --reboot $(if $(strip $(PORT)),--port "$(PORT)",) $(if $(strip $(BLOBS)),--blobs-dir "$(BLOBS)",) "$(IMAGE)"

panel:
	$(PYTHON) tools/bench_control_panel.py $(if $(strip $(PORT)),--port "$(PORT)",)

screenshot:
	$(PYTHON) tools/bench_screenshot.py $(if $(strip $(PORT)),--port "$(PORT)",) \
		--output "$(if $(filter work/out,$(OUTPUT)),work/out/screenshot.png,$(OUTPUT))"

demo-gif:
	$(PYTHON) tools/bench_demo_gif.py $(if $(strip $(PORT)),--port "$(PORT)",) \
		--output "$(if $(filter work/out,$(OUTPUT)),docs/assets/demo.gif,$(OUTPUT))"
