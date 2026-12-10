"""The table-of-contents links of the validate/ documents work in every Markdown viewer.

GitHub makes an anchor from every heading, but Bitbucket, many offline viewers and IDE
previews do not: a link such as [Install](#1-install) then does nothing. So every heading
a #anchor link points to has an explicit <a name="anchor"></a> on the line above it.
"""

import os
import re
import unittest

VALIDATE_DIR = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
LINK_RE = re.compile(r'\]\(([^)\s]*#[^)\s]+)\)')
NAME_RE = re.compile(r'<a name="([^"]+)"></a>')
HEADING_RE = re.compile(r'^#{1,6}\s+\S')


def markdown_files():
    for root, dirs, names in os.walk(VALIDATE_DIR):
        dirs[:] = [d for d in dirs if d not in ('build', 'node_modules') and not d.startswith('.')]
        for name in names:
            if name.endswith('.md'):
                yield os.path.join(root, name)


def anchors(path):
    """Explicit anchors directly above a heading (outside code blocks)."""

    found, fence, previous = set(), False, ''
    with open(path, encoding='utf-8') as handle:
        for line in handle:
            if line.startswith('```'):
                fence = not fence
            if not fence and HEADING_RE.match(line):
                match = NAME_RE.fullmatch(previous.strip())
                if match:
                    found.add(match.group(1))
            previous = line
    return found


class DocsLinksTest(unittest.TestCase):

    def test_every_anchor_link_has_an_explicit_anchor(self):
        missing = []
        for path in markdown_files():
            with open(path, encoding='utf-8') as handle:
                lines = handle.read().split('\n')
            for number, line in enumerate(lines, 1):
                for target in LINK_RE.findall(line):
                    file_part, anchor = target.split('#', 1)
                    target_path = os.path.normpath(os.path.join(os.path.dirname(path), file_part)) \
                        if file_part else path
                    if not target_path.startswith(VALIDATE_DIR + os.sep):
                        continue    # nanopb's own docs stay as upstream has them
                    rel = os.path.relpath(path, VALIDATE_DIR)
                    if not os.path.isfile(target_path):
                        missing.append('%s:%d: %s (no such file)' % (rel, number, target))
                    elif anchor not in anchors(target_path):
                        missing.append('%s:%d: %s (add <a name="%s"></a> above the heading)'
                                       % (rel, number, target, anchor))
        self.assertEqual(missing, [], '\n'.join(missing))


if __name__ == '__main__':
    unittest.main()
