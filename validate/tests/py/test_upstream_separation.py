"""Upgrading nanopb must stay a plain merge: nothing outside validate/ changes.

validate/UPSTREAM names the nanopb commit this tree is based on. Compared with
it, every file outside validate/ must be unchanged, except files nanopb does
not have (our CI workflow .github/workflows/validate_tests.yml), one block
appended to the end of
.gitignore, and the few exact edits listed in UPSTREAM_PATCHES. After merging a new nanopb version, put its commit in
validate/UPSTREAM.

Skipped outside a git checkout, or when the base commit is not available.
"""

import os
import subprocess
import unittest

from helpers import REPO_ROOT, VALIDATE_DIR

#: Paths nanopb does not have; adding them never conflicts with a merge.
FORK_ONLY = ('validate',)
#: Single files nanopb does not have, in folders that are nanopb's (GitHub reads
#: workflows only from .github/workflows/). They may be added, never other files there.
FORK_ONLY_FILES = ('.github/workflows/validate_tests.yml',)
#: Files we may append to (and only append to).
APPEND_ONLY = ('.gitignore',)
#: The only edits allowed in nanopb's own files: exact text replacements, each for a
#: reason nanopb has not fixed yet. The file must be nanopb's with exactly these done.
#: When nanopb fixes it (its file no longer has the old text), take nanopb's file
#: and delete the entry (docs/upgrading-nanopb.md).
UPSTREAM_PATCHES = {
    # GitHub retired the macos-14 runners ("The configuration 'macos-14-arm64-us-default'
    # is not supported"): the job was cancelled before it started.
    '.github/workflows/binary_packages.yml': [('runs-on: macos-14\n', 'runs-on: macos-15\n')],
}


def git(*args):
    return subprocess.run(['git', '-C', REPO_ROOT] + list(args), stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, universal_newlines=True)


class UpstreamSeparationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(VALIDATE_DIR, 'UPSTREAM')) as handle:
            cls.base = handle.read().strip()
        if git('rev-parse', '--is-inside-work-tree').returncode != 0:
            raise unittest.SkipTest('not a git checkout')
        if git('cat-file', '-e', cls.base + '^{commit}').returncode != 0:
            raise unittest.SkipTest('nanopb base commit %s is not in this repository' % cls.base[:12])

    def changed(self):
        """(status, path) of every tracked file that differs from the base (commits and
        uncommitted edits). Untracked files are not part of the fork: a user's own file in
        the checkout (e.g. a test script copied to its root) is not a change to nanopb."""

        out = git('diff', '--name-status', '--no-renames', self.base).stdout
        rows = [line.split('\t', 1) for line in out.splitlines() if line]
        return [(status, path) for status, path in rows]

    def test_nothing_of_nanopb_is_modified(self):
        touched = []
        for status, path in self.changed():
            top = path.split('/', 1)[0]
            if top in FORK_ONLY or path in FORK_ONLY_FILES or path in APPEND_ONLY or path in UPSTREAM_PATCHES:
                continue
            touched.append('%s %s' % (status, path))
        self.assertEqual(touched, [], 'these nanopb files differ from %s; move the change into validate/:\n  %s'
                         % (self.base[:12], '\n  '.join(touched)))

    def test_fork_only_paths_are_new_to_nanopb(self):
        for status, path in self.changed():
            if path.split('/', 1)[0] in FORK_ONLY or path in FORK_ONLY_FILES:
                self.assertNotEqual(status, 'M', '%s exists in nanopb %s: it is not ours to change'
                                    % (path, self.base[:12]))

    def test_upstream_patches_are_exactly_the_listed_edits(self):
        for path, edits in UPSTREAM_PATCHES.items():
            upstream = git('show', '%s:%s' % (self.base, path)).stdout
            for old, new in edits:
                self.assertEqual(upstream.count(old), 1, '%s: nanopb %s no longer has %r once: nanopb changed '
                                 'or fixed it; take nanopb\'s file and update UPSTREAM_PATCHES'
                                 % (path, self.base[:12], old))
                upstream = upstream.replace(old, new)
            with open(os.path.join(REPO_ROOT, path), newline='') as handle:
                ours = handle.read().replace('\r\n', '\n')
            self.assertEqual(ours, upstream, '%s must be nanopb\'s file with only the edits in '
                             'UPSTREAM_PATCHES' % path)

    def test_gitignore_is_only_appended_to(self):
        upstream = git('show', self.base + ':.gitignore').stdout
        with open(os.path.join(REPO_ROOT, '.gitignore')) as handle:
            ours = handle.read()
        self.assertTrue(ours.startswith(upstream), '.gitignore must keep nanopb\'s rules unchanged at the top '
                                                   'and only add a block at the end')


if __name__ == '__main__':
    unittest.main()
