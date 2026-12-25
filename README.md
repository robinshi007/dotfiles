# Dotfiles

## Preview and apply

From the repository root, run `./dot_setup.sh` to preview copying `dotfiles/` to `$HOME`, or `./dot_collect.sh` to preview copying changes back. Preview does not write files; rerun the chosen command with `-r` to apply.

Both commands use the regular files already under `dotfiles/` as the list of paths to sync. Paths are walked recursively, including hidden entries, but `.dot-sync.*` directories are skipped. Only the first component gets a leading dot if it lacks one: `dotfiles/bashrc` maps to `$HOME/.bashrc`, and `dotfiles/config/app/.settings` maps to `$HOME/.config/app/.settings`. `dotfiles/.config/app/.settings` maps to the same destination; do not include both spellings. If any file maps to `$HOME/.dotfiles-backup` or below, the command rejects the entire batch.

## LHM CLI

`./lhm_install.sh` and `./lhm_update.sh` preview by default; `-r` applies the selected operation. See [LHM installation and updates](lhm/README.md#install) for prerequisites and update safety.

**Hold off on unattended production use of `lhm apply all`.** The [2026-12-26 review](docs/reviews/2026-12-26-architecture-security-reliability-review.md) found risks in backup rotation, SSH port detection, Fail2Ban verification and audit rule checks.

## Review collected changes

1. For a new config, manually copy the selected file from `$HOME` to its mapped path under `dotfiles/`. Review it for secrets, then stage or commit it as the initial baseline before collecting; plain `git diff` does not show untracked files.
2. Check `git status --short` and `git diff -- dotfiles/` before collecting so you know which edits are already in the working tree. Run `./dot_collect.sh`, then `./dot_collect.sh -r` if the plan is right.
3. Review `git diff -- dotfiles/` again before staging or committing collected changes. The scripts do not run Git.

## Git and Vim

The shared Git config uses `Example User <user@example.invalid>`. In each repository, set your own identity with `git config --local user.name "<your name>"` and `git config --local user.email "<your email>"`. Leave the placeholders in the managed config so collection does not copy your identity into this repository.

`dotfiles/gitignore` maps to `~/.gitignore`, which Git does not use by default. If you do not already have a global ignore file configured and want to use this one, run `git config --global core.excludesFile "$HOME/.gitignore"`.

When `vim-plug` is missing, Vim automatically downloads `plug.vim` from a pinned commit with curl timeouts (`--connect-timeout 5 --max-time 15`), verifies its SHA-256 checksum, and then runs `:PlugInstall --sync` to install configured plugins. If the host is offline, times out, or fails checksum verification, Vim deletes the temp file, skips plugin loading, and starts cleanly with the base settings.

## Bash terminal and locale

In interactive Bash, `~/.bashrc` exports `TERM=xterm-256color` and `LC_ALL=en_US.UTF-8` only if the respective variable is unset. It preserves existing values, including empty strings and `TERM=dumb` set by Bash itself. The locale default requires `en_US.UTF-8` to be available; run `locale -a` to list installed locales (it may appear as `en_US.utf8`).

Run `term_info` to display `TERM`, `COLORTERM`, `LANG`, `LC_CTYPE`, and `LC_ALL` without changing them. It distinguishes unset from empty values and reports `charset` from `locale charmap` (or `(unavailable)` if the command fails or returns no output).

## Safety and limits

- Setup creates missing files and saves originals it will replace under `$HOME/.dotfiles-backup/batch.XXXXXXXX/`, preserving paths relative to `$HOME`. Collect makes no backup, skips missing home files with a warning, and does not discover new configs. Neither command deletes configs or rewrites identical files.
- Both commands stage files privately. Replacements keep the **destination's** ownership, mode and access ACL. Collecting a `0600` home file onto a `0644` repository file leaves the copy `0644`. Preview and apply warn about wider mode bits but do not evaluate ACLs or block the copy. Check access before running `-r`.
- Symlinks on managed paths, non-regular file entries, mapping collisions, and home targets inside the repository are rejected. The batch is not transactional: a failure can leave some changes applied. Avoid concurrent edits during a run.
- Run `precheck.sh -r` from a directory outside any project, with no active virtual environment. Even with an explicit version, `uv python find --managed-python` can select a project's `.venv` and put its `bin` directory on your global `PATH`. On a first install with no candidate version, `uv` can also follow `.python-version`.
- Check the generated `~/.bash_local` entry before opening a new shell. If it points to a project, back up the file and correct just the managed PATH line. Use `uv python find --system --managed-python VERSION` with the intended installed version and put the returned interpreter's parent directory on `PATH`. A subsequent run can reject the `.venv` line.
- Keep custom `PATH` entries on separate lines outside the `# precheck uv python:` block in `~/.bash_local`. Apply mode validates that managed block before writing anything to `~/.bash_local` and refuses duplicate/orphan markers or lines that mix extra `PATH` entries with the managed `uv` Python entry.

## Platform and tests

Requires Linux, Bash 5.2+, GNU findutils, GNU diffutils (`cmp`), and ACL-enabled GNU coreutils. Debian 13 is verified; Ubuntu 26.04 is a target but is not yet verified. macOS is unsupported.

Run `./test_dot_sync.sh` from the repository root. It uses an isolated temporary home and does not touch your Git state.

Run `./test_term_info.sh` from the repository root to check Bash defaults and `term_info` in an isolated temporary home.

Run `./test_precheck.sh` from the repository root to check `precheck.sh` option handling, `uv` Python update detection, and `~/.bash_local` managed `PATH` updates in an isolated temporary home.
