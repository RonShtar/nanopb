# Upgrading nanopb

How to bring a newer nanopb into this repository, step by step, online or on an
offline machine.

**Contents**

- [Why it is a plain merge](#why-it-is-a-plain-merge)
- [Before you start](#before-you-start)
- [Steps](#steps)
- [Offline machine (no GitHub)](#offline-machine-no-github)
- [If something fails](#if-something-fails)

<a name="why-it-is-a-plain-merge"></a>
## Why it is a plain merge

Everything this fork adds lives in `validate/`. nanopb's own files are never
edited, so a merge of a newer nanopb touches only files we never changed:

- **Outside `validate/`** there are only additions (`CLAUDE.md`, `agent_docs/`, our CI
  workflow `.github/workflows/validate_tests.yml`) and one block at the end of `.gitignore`.
- **One exception, pinned:** `.github/workflows/binary_packages.yml` runs its macOS job on
  `macos-15`, because GitHub retired nanopb's `macos-14` runners. The separation test
  allows exactly that one-line change (`UPSTREAM_PATCHES` in the test).
- **`validate/UPSTREAM`** holds the nanopb commit this tree is based on.
- **`validate/tests/py/test_upstream_separation.py`** fails if any nanopb file
  differs from that commit.
- **`validate/nanopb_validate/nanopb_api.py`** is the only module that uses nanopb
  (generator functions, options, files). If nanopb moves something, the fix goes
  there, never into nanopb's files.

<a name="before-you-start"></a>
## Before you start

- Your work is committed (`git status` shows nothing).
- The tests pass on the current version ([testing.md](testing.md)), so a failure
  later is caused by the upgrade.
- See where you are and what is new:

      cat validate/UPSTREAM                     # the nanopb commit you are on
      git fetch upstream --tags
      git log --oneline $(cat validate/UPSTREAM)..upstream/master    # what the upgrade brings

  No `upstream` remote yet? Add it once:

      git remote add upstream https://github.com/nanopb/nanopb.git

<a name="steps"></a>
## Steps

**1. Make a branch for the upgrade.**

    git switch -c upgrade/nanopb

**2. Merge nanopb.** The latest `master`, or a release tag (`git tag -l "nanopb-*"`):

    git merge upstream/master                 # or: git merge nanopb-0.4.9.3

Expect no conflicts. The only file both sides change is `.gitignore`: if it
conflicts, keep nanopb's lines and keep our block (`# --- nanopb-validate fork ...`)
as the **last** block of the file.

**3. Record the new base.**

    git rev-parse upstream/master > validate/UPSTREAM            # Linux, Git Bash
    git rev-parse upstream/master | Set-Content -Encoding ascii validate/UPSTREAM   # Windows PowerShell

For a tag use `git rev-parse "nanopb-0.4.9.3^{commit}"`. (In Windows PowerShell,
`>` writes UTF-16: use the `Set-Content` line.)

    git commit -am "Upgrade nanopb to $(git rev-parse --short upstream/master)"

**4. Run the two upgrade tests.** They answer "is nanopb still untouched?" and
"is everything we use from nanopb still there?" in a second:

    cd validate/tests/py
    python -m unittest test_upstream_separation test_nanopb_api
    cd ../../..

**5. Check real protos.**

    python validate/nanopb_validate check validate/examples/stress/protos
    python validate/nanopb_validate check path/to/your/protos

**6. Run all the tests**, nanopb's own included, in the order of
[testing.md](testing.md).

**7. Regenerate and reinstall.**

- Run `gen` again for your protocols and rebuild your firmware with the new runtime:
  generated code and `pb_validate.h` must come from the same checkout.
- Reinstall the Wireshark tools: they run their own copy of nanopb, so Wireshark keeps
  the old one until you do.

      python validate/nanopb_validate wireshark install

**8. Push and open a pull request.**

    git push -u fork upgrade/nanopb

<a name="offline-machine-no-github"></a>
## Offline machine (no GitHub)

On a machine **with** internet, pack nanopb's history into one file:

    git fetch upstream --tags
    git bundle create nanopb-upstream.bundle upstream/master --tags

Copy `nanopb-upstream.bundle` to the offline machine. There, in your checkout:

    git fetch /path/to/nanopb-upstream.bundle "refs/remotes/upstream/master:refs/remotes/upstream/master" --tags

Then continue with [step 1](#steps): `upstream/master` and the tags are now there.

<a name="if-something-fails"></a>
## If something fails

| What fails | What it means | What to do |
|---|---|---|
| merge conflict outside `.gitignore` | a nanopb file was changed in this fork | `git diff $(cat validate/UPSTREAM) HEAD -- <file>` shows the change; move it into `validate/` and take nanopb's file |
| `test_upstream_separation` | a nanopb file differs from `validate/UPSTREAM`, or `UPSTREAM` was not updated | update `UPSTREAM` (step 3); the test names each file that differs |
| merge conflict in `.github/workflows/binary_packages.yml`, or `test_upstream_patches_are_exactly_the_listed_edits` fails | nanopb changed that file (probably fixed the macOS runner itself) | take nanopb's file (`git checkout upstream/master -- .github/workflows/binary_packages.yml`); if it no longer says `macos-14`, delete its entry from `UPSTREAM_PATCHES` |
| `test_nanopb_api` | nanopb renamed or moved something this tool uses | fix `validate/nanopb_validate/nanopb_api.py` only |
| `check` or `gen` errors | the same, seen on real protos | as above; the error names the function or option |
| generated code: `#error "pb_validate.h is older than this generated code"` | old runtime files in your build | copy `validate/runtime/*` (or `gen --with-runtime`) from the upgraded checkout |
| link error `..._d1_l10_v16_m256_rel_f16` | the library and the generated code were built with different `PB_*` settings | build everything with the same defines ([generated-c.md](generated-c.md#settings-that-must-match-in-every-file)) |
| Wireshark shows the old behaviour | the plugins still run the old copy | `python validate/nanopb_validate wireshark install` again |
