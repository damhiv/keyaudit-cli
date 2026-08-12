#!/usr/bin/env bash
set -euo pipefail

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
FIXTURE="$ROOT/tests/fixtures/profile.sh"

OUTPUT=$("$ROOT/bin/keyaudit" --config "$ROOT/keyaudit.toml" "$FIXTURE")
case "$OUTPUT" in
  *"API_TOKEN"*) ;;
  *) printf 'missing API_TOKEN finding\n' >&2; exit 1 ;;
esac
case "$OUTPUT" in
  *"AWS_SECRET_ACCESS_KEY"*) ;;
  *) printf 'missing AWS_SECRET_ACCESS_KEY finding\n' >&2; exit 1 ;;
esac
if printf '%s\n' "$OUTPUT" | grep -q 'PUBLIC_TOKEN_NAME'; then
  printf 'allowlisted name was reported\n' >&2
  exit 1
fi
if printf '%s\n' "$OUTPUT" | grep -q 'TOKENIZER_PATH'; then
  printf 'allowlisted tokenizer path was reported\n' >&2
  exit 1
fi

JSON=$("$ROOT/bin/keyaudit" --config "$ROOT/keyaudit.toml" --format json "$FIXTURE")
printf '%s' "$JSON" | python3 -c 'import json, sys; data = json.load(sys.stdin); assert data["count"] == 2; names = {item["name"] for item in data["findings"]}; assert names == {"API_TOKEN", "AWS_SECRET_ACCESS_KEY"}'

EXCLUDED=$("$ROOT/bin/keyaudit" --config "$ROOT/keyaudit.toml" --exclude fixtures "$FIXTURE")
if [ -n "$EXCLUDED" ]; then
  printf 'exclude filter did not suppress output\n' >&2
  exit 1
fi

if "$ROOT/bin/keyaudit" --config "$ROOT/keyaudit.toml" --fail-on-findings "$FIXTURE" >/dev/null; then
  printf 'fail-on-findings did not fail\n' >&2
  exit 1
fi

if "$ROOT/bin/keyaudit" --config "$ROOT/keyaudit.toml" --strict "$ROOT/tests/fixtures/missing.sh" >/dev/null 2>&1; then
  printf 'strict missing profile did not fail\n' >&2
  exit 1
fi

printf 'ok\n'
