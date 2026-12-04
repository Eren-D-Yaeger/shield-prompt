#!/usr/bin/env bash
set -euo pipefail
test -f rules/threat_rules.yaml
cd api && python -m pytest -v
