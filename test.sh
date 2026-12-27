#!/bin/sh
# Runs every check at the same time, in throwaway containers.
set -u
cd "$(dirname "$0")"
logs=$(mktemp -d); net=gatecube-test-$$
docker network create "$net" >/dev/null
docker run -d --rm --name "$net" --network "$net" --tmpfs /var/lib/postgresql -e POSTGRES_PASSWORD=t postgres:18-alpine >/dev/null
trap 'docker rm -f "$net" >/dev/null; docker network rm "$net" >/dev/null; rm -rf "$logs"' EXIT
docker run --rm --user 0 -v "$PWD/scanner:/t:ro" --entrypoint sh gatecube-scanner:local -c \
  'pip install -q --root-user-action=ignore pytest && cd /t && PYTHONPATH=/t pytest -q -p no:cacheprovider tests' >"$logs/scanner" 2>&1 & a=$!
docker run --rm --user 0 --network "$net" -v "$PWD/server:/t:ro" -e ADMIN_PASSWORD=t -e SECRET_KEY=t \
  -e DATABASE_URL="postgresql://postgres:t@$net/postgres" -v /var/run/docker.sock:/var/run/docker.sock gatecube-server:local sh -c \
  'pip install -q --root-user-action=ignore pytest httpx2 && cd /t && PYTHONPATH=/t pytest -q -p no:cacheprovider tests' >"$logs/server" 2>&1 & b=$!
(cd web && npx tsc --noEmit) >"$logs/web" 2>&1 & c=$!
fail=0
wait $a || fail=1; wait $b || fail=1; wait $c || fail=1
for part in scanner server web; do echo "== $part"; tail -40 "$logs/$part"; done
[ $fail = 0 ] && echo "All checks passed" || echo "Some checks failed"
exit $fail
