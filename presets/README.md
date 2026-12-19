# Starter Preset Templates

Zero-PII, device-agnostic POSIX shell templates for `mb preset`.

> **Manual Approval Required**: Never auto-approve or auto-execute downloaded scripts. Review each script first, copy it to a location you control, and run `mb preset approve` manually to lock its exact `sha256` in `presets.toml`.

## Templates (`presets/linux/`)

| Script | Purpose | Arguments | Suggested `args_regex` |
| --- | --- | --- | --- |
| `sys-status.sh` | Hostname, uptime, loadavg, memory summary, root disk usage | None | *(omit)* |
| `git-status.sh` | Branch, HEAD short SHA, dirty/clean state, ahead/behind | `<repo_dir>` | `^/[a-zA-Z0-9._/-]+$` |
| `git-pull-ff.sh` | Fast-forward-only pull (refuses dirty working tree) | `<repo_dir>` | `^/[a-zA-Z0-9._/-]+$` |
| `log-tail.sh` | Safe log tail (regular file only, rejects symlinks and sensitive paths) | `<log_file> [lines]` (default `30`, max `200`) | `^(/[a-zA-Z0-9._/-]+|[1-9][0-9]{0,2})$` |

## Example `mb preset approve` Commands

Replace `<path-to-presets>` with the absolute directory where you placed the reviewed scripts:

```bash
chmod 0755 <path-to-presets>/*.sh

mb preset approve sys-status <path-to-presets>/sys-status.sh --timeout 15

mb preset approve git-status <path-to-presets>/git-status.sh \
  --timeout 15 \
  --args-regex '^/[a-zA-Z0-9._/-]+$'

mb preset approve git-pull-ff <path-to-presets>/git-pull-ff.sh \
  --timeout 60 \
  --args-regex '^/[a-zA-Z0-9._/-]+$'

mb preset approve log-tail <path-to-presets>/log-tail.sh \
  --timeout 15 \
  --args-regex '^(/[a-zA-Z0-9._/-]+|[1-9][0-9]{0,2})$'
```

## Example Usage

```bash
mb preset list
mb preset run sys-status
mb preset run git-status --arg /path/to/repo
mb preset run git-pull-ff --arg /path/to/repo
mb preset run log-tail --arg /path/to/app.log --arg 50
mb preset log <job_id>
```

Note: `mb preset run` executes scripts via direct `exec` with no shell interpolation, verifies `sha256` before every run, enforces a non-blocking per-preset lock, and writes full output to `logs/<job_id>.log`. For side-by-side testing, use `MB_CONFIG_DIR` or `--config-dir`.
