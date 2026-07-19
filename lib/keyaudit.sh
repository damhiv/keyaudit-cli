# shellcheck shell=bash

trim() {
  printf '%s' "$1" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'
}

die() {
  printf 'keyaudit: %s\n' "$*" >&2
  exit 3
}

parse_array() {
  local raw=$1
  local -n out=$2
  local item
  local -a parts=()
  raw=${raw#[}
  raw=${raw%]}
  IFS=',' read -r -a parts <<< "$raw"
  out=()
  for item in "${parts[@]}"; do
    item=$(trim "$item")
    item=$(printf '%s' "$item" | tr -d '"')
    if [ -n "$item" ]; then
      out+=("$item")
    fi
  done
}

load_config() {
  local file=$1
  local section=""
  local line key value
  if [ ! -r "$file" ]; then
    printf 'keyaudit: cannot read config: %s\n' "$file" >&2
    return 1
  fi
  while IFS= read -r line || [ -n "$line" ]; do
    line=${line%%#*}
    line=$(trim "$line")
    [ -z "$line" ] && continue
    case "$line" in
      \[*\])
        section=${line#[}
        section=${section%]}
        continue
        ;;
    esac
    key=${line%%=*}
    value=${line#*=}
    key=$(trim "$key")
    value=$(trim "$value")
    value=${value%\"}
    value=${value#\"}
    case "$section.$key" in
      scan.max_bytes) CONFIG_MAX_BYTES=$value ;;
      heuristics.secret_names) SECRET_RE=$value ;;
      heuristics.require_export)
        if [ "$value" = "true" ]; then
          REQUIRE_EXPORT=1
        else
          REQUIRE_EXPORT=0
        fi
        ;;
      allow.names) parse_array "$value" ALLOW_NAMES ;;
      exclude.paths) parse_array "$value" EXCLUDE_PATHS ;;
    esac
  done < "$file"
}

path_excluded() {
  local path=$1
  local pattern
  for pattern in "${EXCLUDE_PATHS[@]}"; do
    case "$path" in
      *"$pattern"*) return 0 ;;
    esac
  done
  return 1
}

is_allowed() {
  local name=$1
  local allowed
  for allowed in "${ALLOW_NAMES[@]}"; do
    if [ "$name" = "$allowed" ]; then
      return 0
    fi
  done
  return 1
}

json_escape() {
  printf '%s' "$1" | sed 's/"/\\"/g'
}

scan_file() {
  local file=$1
  local line trimmed rest name upper lineno size
  if [ ! -e "$file" ]; then
    if [ "$STRICT" -eq 1 ]; then
      printf 'keyaudit: missing profile: %s\n' "$file" >&2
      return 2
    fi
    return 0
  fi
  if [ ! -f "$file" ] || [ ! -r "$file" ]; then
    printf 'keyaudit: unreadable profile: %s\n' "$file" >&2
    return 2
  fi
  if path_excluded "$file"; then
    return 0
  fi
  size=$(wc -c < "$file" 2>/dev/null || printf '0')
  size=$(trim "$size")
  if [ "$size" -gt "$CONFIG_MAX_BYTES" ] 2>/dev/null; then
    printf 'keyaudit: skipping large file: %s\n' "$file" >&2
    return 0
  fi
  lineno=0
  while IFS= read -r line || [ -n "$line" ]; do
    lineno=$((lineno + 1))
    trimmed=$(trim "$line")
    [ -z "$trimmed" ] && continue
    case "$trimmed" in
      export\ *) rest=${trimmed#export} ;;
      *)
        if [ "$REQUIRE_EXPORT" -eq 0 ]; then
          rest=$trimmed
        else
          continue
        fi
        ;;
    esac
    rest=$(trim "$rest")
    case "$rest" in
      -*) continue ;;
    esac
    name=${rest%%=*}
    name=$(trim "$name")
    name=${name%%[[:space:]]*}
    case "$name" in
      ''|*[!A-Za-z0-9_]*) continue ;;
    esac
    case "$name" in
      [A-Za-z_]*) ;;
      *) continue ;;
    esac
    if is_allowed "$name"; then
      continue
    fi
    upper=$(printf '%s' "$name" | tr '[:lower:]' '[:upper:]')
    if [[ "$upper" =~ $SECRET_RE ]]; then
      FINDINGS+=("$file|$lineno|$name")
    fi
  done < "$file"
  return 0
}

emit_text() {
  local item file line name
  for item in "${FINDINGS[@]}"; do
    file=${item%%|*}
    item=${item#*|}
    line=${item%%|*}
    name=${item#*|}
    printf '%s:%s: exported secret-like variable %s\n' "$file" "$line" "$name"
  done
}

emit_json() {
  local item file line name first=1
  printf '{"findings":['
  for item in "${FINDINGS[@]}"; do
    file=${item%%|*}
    item=${item#*|}
    line=${item%%|*}
    name=${item#*|}
    if [ "$first" -eq 1 ]; then
      first=0
    else
      printf ','
    fi
    printf '{"file":"%s","line":%s,"name":"%s"}' "$(json_escape "$file")" "$line" "$(json_escape "$name")"
  done
  printf '],"count":%s}\n' "${#FINDINGS[@]}"
}

emit_findings() {
  case "$1" in
    json) emit_json ;;
    *) emit_text ;;
  esac
}

STRICT=${STRICT:-0}
CONFIG_MAX_BYTES=${CONFIG_MAX_BYTES:-262144}
SECRET_RE=${SECRET_RE:-'(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)'}
REQUIRE_EXPORT=${REQUIRE_EXPORT:-1}
ALLOW_NAMES=()
EXCLUDE_PATHS=()
FINDINGS=()
