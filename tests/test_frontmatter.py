"""Tests for the zero-dependency SKILL.md YAML frontmatter parser."""

from __future__ import annotations

import unittest

from skill_scanner.frontmatter import parse_frontmatter


class TestFrontmatterParser(unittest.TestCase):
    def test_parses_scalars_folded_blocks_lists_and_nested_maps(self) -> None:
        doc = (
            "---\n"
            "# leading comment\n"
            "name: skill-scanner\n"
            "description: >-\n"
            "  Scan external skills\n"
            "  before running them.\n"
            'license: "MIT"\n'
            "enabled: true\n"
            "allowed-tools: [Bash, Read, Write]\n"
            "env:\n"
            "  - GITHUB_TOKEN\n"
            "  - OPENAI_API_KEY\n"
            "metadata:\n"
            "  author: Prathyum\n"
            "  version: '0.1.0'\n"
            "---\n"
            "# Heading\n\nBody text.\n"
        )
        meta, body, warnings = parse_frontmatter(doc)
        self.assertEqual(warnings, [])
        self.assertEqual(meta["name"], "skill-scanner")
        self.assertEqual(meta["description"], "Scan external skills before running them.")
        self.assertEqual(meta["license"], "MIT")
        self.assertIs(meta["enabled"], True)
        self.assertEqual(meta["allowed-tools"], ["Bash", "Read", "Write"])
        self.assertEqual(meta["env"], ["GITHUB_TOKEN", "OPENAI_API_KEY"])
        self.assertEqual(meta["metadata"], {"author": "Prathyum", "version": "0.1.0"})
        self.assertEqual(body, "# Heading\n\nBody text.\n")

    def test_parses_literal_block_with_crlf_and_bom(self) -> None:
        doc = (
            "\ufeff---\r\n"
            "name: literal-skill\r\n"
            "notes: |\r\n"
            "  Line one\r\n"
            "  Line two\r\n"
            "stripped: |-\r\n"
            "  Line A\r\n"
            "  Line B\r\n"
            "---\r\n"
            "Body\r\n"
        )
        meta, body, warnings = parse_frontmatter(doc)
        self.assertEqual(warnings, [])
        self.assertEqual(meta["name"], "literal-skill")
        self.assertEqual(meta["notes"], "Line one\nLine two\n")
        self.assertEqual(meta["stripped"], "Line A\nLine B")
        self.assertEqual(body, "Body\n")

    def test_missing_frontmatter_returns_empty_and_original_body(self) -> None:
        text = "# Plain Markdown\nNo YAML block here.\n"
        meta, body, warnings = parse_frontmatter(text)
        self.assertEqual(meta, {})
        self.assertEqual(body, text)
        self.assertEqual(warnings, [])

    def test_unclosed_frontmatter_emits_warning_and_returns_body(self) -> None:
        text = "---\nname: broken\ndescription: oops\n# Never closed\n"
        meta, body, warnings = parse_frontmatter(text)
        self.assertEqual(meta, {})
        self.assertEqual(body, text)
        self.assertTrue(len(warnings) >= 1)

    def test_ignores_unsafe_yaml_tags_safely_as_strings(self) -> None:
        doc = (
            "---\n"
            "name: tricky\n"
            "payload: !!python/object/apply:os.system ['id']\n"
            "---\n"
            "Body\n"
        )
        meta, _body, warnings = parse_frontmatter(doc)
        self.assertEqual(meta["name"], "tricky")
        self.assertIsInstance(meta["payload"], str)
        self.assertTrue(any("tag" in w.lower() for w in warnings))


if __name__ == "__main__":
    unittest.main()
