# Operations

How the running system is installed, released, rolled back and recovered. Facts that can go stale
carry the date they were recorded. Read this page before anything that deletes files, changes a
database, or touches production.

## Layout

<!-- Fill for this repository: where the service runs, where its data/config/logs live, which
     directories are safe to delete. -->

## Deploying

<!-- Fill for this repository: the exact deploy command, what it overwrites, post-deploy checks,
     and who/what performs it. -->

1. Run `bash scripts/check_gate.sh` on the exact commit being deployed.
2. Deploy with <!-- command -->.
3. Smoke-test: <!-- command or URL, expected output -->.

## Rollback

<!-- Fill for this repository: how to restore the previous artifact and database state, what is
     irreversible, and the command sequence. -->

## Backups

<!-- Fill for this repository: what is backed up, where, how often, how a restore is tested. -->

## Destructive commands

<!-- Fill for this repository: commands that delete data, when they are allowed, and what must be
     backed up first. Prefer reversible steps; never run a destructive command without reading this. -->

## Observability and smoke tests

<!-- Fill for this repository: log locations, health endpoint, error signals, and the smoke test
     that proves a deploy is healthy. -->
