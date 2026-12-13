# Running Homebrew from the Agent's root service on macOS

Research for [#316](https://github.com/mtelahun/valence-rmm/issues/316) (map: #293).

**Question.** Homebrew refuses to run as root. How can a root launchd service run
`brew outdated`, `brew upgrade` and `brew install`: as the prefix owner, via
`sudo -u`, or not at all? Which prefix, which owner, and do casks differ from formulae?

Sources are Homebrew's `brew.sh`, `docs/Installation.md` and `docs/FAQ.md` at the
`HEAD` of Homebrew/brew (read 2026-12-13), plus docs.brew.sh. Links are at the end.

## Answer

1. **Plain `brew` as root is refused.** `check-run-command-as-root` in `brew.sh`
   dies with "Running Homebrew as root is extremely dangerous and no longer
   supported" when `EUID == 0`. Exempt: containers/CI, `as-console-user`,
   `as-brew-user`, `setup-sandbox`, `services` and `--prefix`.
2. **Use `brew as-brew-user <command>`.** It is built for this case: a root-owned
   MDM/Munki/Jamf-style job (the `brew.sh` comment names them). It runs the
   command as the owner of `HOMEBREW_PREFIX`, with the owner's home and a clean
   environment, "including when no user is logged in". When already root and sudo
   is disabled or unavailable, it switches through macOS `login`. No console login
   is needed. `brew as-console-user` does the same for the logged-in desktop user
   and fails if nobody is logged in, so it is the wrong choice for a daemon.
3. **Do not hand-roll `sudo -u owner brew ...`.** `as-brew-user` is the supported
   form and handles home, environment, working directory and group membership.
4. **Prefix and owner.** Apple Silicon: `/opt/homebrew` (installer default). Intel:
   `/usr/local` (`brew.sh` calls it the usual prefix; Intel is Tier 3). A
   root-owned prefix is rejected. Homebrew is designed for one owning account
   (may be a dedicated account); multi-user setups are unsupported. The owner
   needs a writable home and write access to the prefix.
5. **Formulae vs casks.** Formula install/upgrade needs no sudo after the initial
   install. Some casks do: `.pkg`-based casks run the installer with sudo
   (`cask/artifact/pkg.rb`: `requires_sudo? = true`), as do some keyboard layouts
   and system services. `as-brew-user` runs those sudo calls as the owner, so the
   owner needs sudo permitted by sudoers without a password prompt, or the cask
   fails. `HOMEBREW_NO_SUDO=1` makes such casks fail fast, before installation.
   Sudo-free app casks can use `--appdir="$HOME/Applications"`.
6. **Security cost.** Invoking `as-brew-user` under root "trusts the Homebrew
   prefix owner to run arbitrary code as root": whoever can write to `brew` or the
   code it loads before the user switch gets root. The Agent should only do this
   when the prefix owner is a trusted admin account, and should refuse a prefix
   writable by others.

## What the Agent should run

Spawn by absolute path (the Agent's convention), as root:

```
/opt/homebrew/bin/brew as-brew-user outdated --json=v2
/opt/homebrew/bin/brew as-brew-user outdated --json=v2 --cask [--greedy]
/opt/homebrew/bin/brew as-brew-user upgrade [--cask] <name>
/opt/homebrew/bin/brew as-brew-user install [--cask] <name>
```

Detect the binary at `/opt/homebrew/bin/brew`, then `/usr/local/bin/brew`; the
owner is the owner of its prefix directory. For unattended installs the command
docs give `brew as-brew-user install --yes <formula>`. `--greedy` adds
`version :latest` and self-updating casks to `outdated`. `as-brew-user` uses a
clean environment, so variables set on the Agent do not pass through; put settings
such as `HOMEBREW_NO_AUTO_UPDATE` in the owner's `brew.env` (documented as loaded).

## Not verified / risks

- `as-brew-user` and `HOMEBREW_NO_SUDO` are in HEAD docs and source. I did not
  check which released Homebrew version added them, so older installs may lack the
  command. Probe at runtime (`brew help as-brew-user`) and report "unsupported
  Homebrew" otherwise.
- Not tested on a real Mac. The cask sudoers setup (including
  `HOMEBREW_SUDO_THROUGH_SUDO_USER`) is from docs only.
- No Homebrew prefix at all (common on managed Macs): nothing to do; report
  "Homebrew not installed". Installing Homebrew itself is out of scope.
- I did not survey third-party MDM/RMM docs beyond Homebrew's own note that
  `as-brew-user` exists for MDM/Munki/Jamf workflows.

## Sources

- https://github.com/Homebrew/brew/blob/HEAD/Library/Homebrew/brew.sh (`check-run-command-as-root`)
- https://github.com/Homebrew/brew/blob/HEAD/Library/Homebrew/cmd/as-brew-user.rb
- https://github.com/Homebrew/brew/blob/HEAD/Library/Homebrew/cmd/as-console-user.rb
- https://github.com/Homebrew/brew/blob/HEAD/docs/Installation.md ("Running without sudo", "Running as the Homebrew owner", "Casks requiring sudo")
- https://docs.brew.sh/FAQ (why sudo is bad; one owning account)
- https://github.com/Homebrew/brew/blob/HEAD/Library/Homebrew/cask/artifact/pkg.rb
- https://docs.brew.sh/Manpage (`outdated --json`, `--cask`, `--greedy`, env vars)
