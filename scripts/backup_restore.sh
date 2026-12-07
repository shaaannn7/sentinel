#!/usr/bin/env bash
# Backup, integrity verification, and restore tool for SENTINEL database and uploaded artifacts.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/backup_restore.sh backup  --db-url <url> --upload-dir <dir> --backup-dir <dir>
  scripts/backup_restore.sh verify  --backup-dir <dir>
  scripts/backup_restore.sh restore --backup-dir <dir> --db-url <url> --upload-dir <dir>

Supports PostgreSQL (postgresql:// / postgresql+psycopg2://) via pg_dump/pg_restore
and SQLite (sqlite:///path/to/file.db) via sqlite3/python backup API.
EOF
}

if [[ $# -lt 1 ]]; then
  usage
  exit 1
fi

COMMAND="$1"
shift

DB_URL="${DATABASE_URL:-}"
UPLOAD_DIR="${UPLOAD_DIR:-}"
BACKUP_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --db-url)
      DB_URL="${2:?Missing value for --db-url}"
      shift 2
      ;;
    --upload-dir)
      UPLOAD_DIR="${2:?Missing value for --upload-dir}"
      shift 2
      ;;
    --backup-dir)
      BACKUP_DIR="${2:?Missing value for --backup-dir}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ -z "${BACKUP_DIR}" ]]; then
  echo "ERROR: --backup-dir is required" >&2
  exit 1
fi

hash_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

sqlite_path_from_url() {
  python3 - "$1" <<'PY'
import sys
url = sys.argv[1]
if url.startswith("sqlite+pysqlite:///"):
    print(url[len("sqlite+pysqlite:///"):])
elif url.startswith("sqlite:///"):
    print(url[len("sqlite:///"):])
else:
    raise SystemExit(1)
PY
}

normalize_pg_url() {
  python3 - "$1" <<'PY'
import sys
url = sys.argv[1]
print(url.replace("postgresql+psycopg2://", "postgresql://", 1))
PY
}

do_backup() {
  if [[ -z "${DB_URL}" || -z "${UPLOAD_DIR}" ]]; then
    echo "ERROR: backup requires --db-url and --upload-dir" >&2
    exit 1
  fi
  mkdir -p "${BACKUP_DIR}"
  local manifest_sum="${BACKUP_DIR}/SHA256SUMS"
  : > "${manifest_sum}"

  if [[ "${DB_URL}" == sqlite* ]]; then
    local db_file
    db_file="$(sqlite_path_from_url "${DB_URL}")"
    if [[ ! -f "${db_file}" ]]; then
      echo "ERROR: SQLite file not found: ${db_file}" >&2
      exit 1
    fi
    python3 - "${db_file}" "${BACKUP_DIR}/database.sqlite3" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1])
dst = sqlite3.connect(sys.argv[2])
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()
PY
    printf "engine=sqlite\n" > "${BACKUP_DIR}/backup.meta"
    echo "$(hash_file "${BACKUP_DIR}/database.sqlite3")  database.sqlite3" >> "${manifest_sum}"
  elif [[ "${DB_URL}" == postgresql* ]]; then
    local pg_url
    pg_url="$(normalize_pg_url "${DB_URL}")"
    pg_dump --format=custom --no-owner --no-acl --dbname="${pg_url}" --file="${BACKUP_DIR}/database.dump"
    printf "engine=postgresql\n" > "${BACKUP_DIR}/backup.meta"
    echo "$(hash_file "${BACKUP_DIR}/database.dump")  database.dump" >> "${manifest_sum}"
  else
    echo "ERROR: Unsupported database scheme in DB_URL" >&2
    exit 1
  fi

  mkdir -p "${UPLOAD_DIR}"
  tar -czf "${BACKUP_DIR}/uploads.tar.gz" -C "${UPLOAD_DIR}" .
  echo "$(hash_file "${BACKUP_DIR}/uploads.tar.gz")  uploads.tar.gz" >> "${manifest_sum}"
  date -u +"created_at=%Y-%m-%dT%H:%M:%SZ" >> "${BACKUP_DIR}/backup.meta"
  echo "Backup written to ${BACKUP_DIR}"
}

do_verify() {
  if [[ ! -f "${BACKUP_DIR}/SHA256SUMS" || ! -f "${BACKUP_DIR}/backup.meta" ]]; then
    echo "ERROR: Missing SHA256SUMS or backup.meta in ${BACKUP_DIR}" >&2
    exit 1
  fi
  (cd "${BACKUP_DIR}" && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi)
  tar -tzf "${BACKUP_DIR}/uploads.tar.gz" >/dev/null
  echo "Backup verification passed: ${BACKUP_DIR}"
}

do_restore() {
  if [[ -z "${DB_URL}" || -z "${UPLOAD_DIR}" ]]; then
    echo "ERROR: restore requires --db-url and --upload-dir" >&2
    exit 1
  fi
  do_verify

  if grep -q "^engine=sqlite$" "${BACKUP_DIR}/backup.meta"; then
    local db_file
    db_file="$(sqlite_path_from_url "${DB_URL}")"
    mkdir -p "$(dirname "${db_file}")"
    python3 - "${BACKUP_DIR}/database.sqlite3" "${db_file}" <<'PY'
import sqlite3, sys
src = sqlite3.connect(sys.argv[1])
dst = sqlite3.connect(sys.argv[2])
try:
    src.backup(dst)
finally:
    dst.close()
    src.close()
PY
  elif grep -q "^engine=postgresql$" "${BACKUP_DIR}/backup.meta"; then
    local pg_url
    pg_url="$(normalize_pg_url "${DB_URL}")"
    pg_restore --clean --if-exists --no-owner --no-acl --dbname="${pg_url}" "${BACKUP_DIR}/database.dump"
  else
    echo "ERROR: Unrecognized engine in backup.meta" >&2
    exit 1
  fi

  rm -rf "${UPLOAD_DIR}"
  mkdir -p "${UPLOAD_DIR}"
  tar -xzf "${BACKUP_DIR}/uploads.tar.gz" -C "${UPLOAD_DIR}"
  echo "Restore completed into ${DB_URL} and ${UPLOAD_DIR}"
}

case "${COMMAND}" in
  backup)
    do_backup
    ;;
  verify)
    do_verify
    ;;
  restore)
    do_restore
    ;;
  *)
    echo "Unknown command: ${COMMAND}" >&2
    usage
    exit 1
    ;;
esac
