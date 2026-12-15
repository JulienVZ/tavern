#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Creates, in the PostgreSQL of the development stack, a database reserved
# for the automated tests, and prints its URL. The tests create accounts by
# the hundred: they never run on the database of the instance itself, and
# refuse any database whose name does not end in "_test".
#
# Usage, from the repository root (the stack must be up, see init.sh --dev):
#
#   TAVERN_TEST_DATABASE_URL=$(./deploy/scripts/test-db.sh) \
#     cargo test --package tavern-server --package tavern-e2e-tests -- --ignored
#
#   ./deploy/scripts/test-db.sh --reset    # drop it and start from an empty one
#
# --reset drops the test databases only: tavern_test, and those a test makes
# for itself (tavern_<id>_test) and left behind when its process was killed.
# Each name is checked before it is dropped: lowercase letters, digits and
# underscores, "tavern_test" or "tavern_..._test", never the instance's own
# database (POSTGRES_DB); the script stops if that one has a test's name.
# Run it before each whole local run of the end-to-end tests, as the CI
# starts from an empty service.
#
# Never run --reset while tests run: the databases are dropped WITH (FORCE),
# which closes the connections of a run under way and stops it.

set -eu

cd "$(dirname "$0")/.."

if [ ! -f .env ]; then
    echo "test-db.sh: deploy/.env not found. Run ./scripts/init.sh --dev first." >&2
    exit 1
fi

get_value() {
    sed -n "s/^$1=//p" .env | head -n 1
}

user=$(get_value POSTGRES_USER)
user=${user:-tavern}
password=$(get_value POSTGRES_PASSWORD)
port=$(get_value DEV_POSTGRES_PORT)
port=${port:-5432}
name=tavern_test
instance_database=$(get_value POSTGRES_DB)
instance_database=${instance_database:-tavern}

# Whether $1 names a test database: never the instance's own.
is_test_database() {
    [ "$1" != "$instance_database" ] || return 1
    case "$1" in
        *[!a-z0-9_]*) return 1 ;;
        tavern_test | tavern_*_test) return 0 ;;
        *) return 1 ;;
    esac
}

case "$instance_database" in
    tavern_test | tavern_*_test)
        echo "test-db.sh: the instance's database ($instance_database) has a test's name: nothing done." >&2
        exit 1
        ;;
esac

psql() {
    docker compose exec -T postgres psql --username "$user" --dbname postgres \
        --quiet --tuples-only --no-align "$@"
}

if [ "${1:-}" = "--reset" ]; then
    for database in $(psql --command \
        "SELECT datname FROM pg_database WHERE datname ~ '^tavern(_[a-z0-9_]+)?_test$'"); do
        if is_test_database "$database"; then
            echo "test-db.sh: dropping $database" >&2
            psql --command "DROP DATABASE IF EXISTS \"$database\" WITH (FORCE)" >&2
        else
            echo "test-db.sh: $database kept: not a test database" >&2
        fi
    done
fi
if [ -z "$(psql --command "SELECT 1 FROM pg_database WHERE datname = '$name'")" ]; then
    psql --command "CREATE DATABASE $name OWNER \"$user\"" >&2
fi

echo "postgres://${user}:${password}@localhost:${port}/${name}"
