---
description: Require reading the matching authoring guide before writing commands, agents, skills, or rules, and updating the matching registries, catalogs, and Cursor twins after. Fires when editing files under .claude/commands/, .claude/agents/, .claude/skills/, or .claude/rules/.
alwaysApply: false
paths:
  - ".claude/commands/**"
  - ".claude/agents/**"
  - ".claude/skills/**"
  - ".claude/rules/**"
globs:
  - ".claude/commands/**"
  - ".claude/agents/**"
  - ".claude/skills/**"
  - ".claude/rules/**"
---

# Runtime Authoring Discipline

## Mandate

Before writing or editing any file under `.claude/commands/`, `.claude/agents/`,
`.claude/skills/`, or `.claude/rules/`, read the matching authoring guide and
apply its conventions. After writing, update the matching registries, catalogs,
and `.cursor/rules/*.mdc` twins so the runtime stays consistent.

## File-Type to Guide to Registry Mapping

| File written | Read this guide first | Then update these |
|---|---|---|
| `.claude/commands/*.md` | `.claude/docs/command_authoring_guide.md` | `.claude/commands/registry.json`, `.claude/commands/README.md` (table row, detail section, Files list), `.claude/helpers/command_validation.py` `_COMMAND_REQUIREMENTS` when preflight is needed |
| `.claude/agents/*.md` | `.claude/docs/agent_authoring_guide.md` | `.claude/agents/registry.json`, `.claude/agents/README.md` |
| `.claude/skills/*/SKILL.md` | `.claude/docs/skill_authoring_guide.md` | `.claude/skills/registry.json`, `.claude/skills/README.md`, `.claude/helpers/__init__.py` when new helper symbols are exposed, `.claude/tests/` when scripts are added |
| `.claude/rules/*.md` | `.claude/AGENTS.md` (Rule Twins convention) & `.claude/tests/test_mdc_twins.py` | Synchronize `.claude/.cursor/rules/<name>.mdc` and `.cursor/rules/<name>.mdc` (strict LF, no BOM, Option 2 frontmatter) |

For AI scanner skills, also read `.claude/docs/ai_scanner_authoring_guide.md`.

## Automated Consistency Checks

The test suite validates registry, helper, and rule-twin consistency
deterministically. Run these tests after any command, agent, skill, helper,
or rule change:

```bash
python -m pytest .claude/tests/test_infrastructure_consistency.py .claude/tests/test_mdc_twins.py -v
```

- If a command, agent, or skill `.md` is added without matching `registry.json`
  and `README.md` entries, `test_infrastructure_consistency.py` fails.
- If a helper module is added without `helpers/__init__.py` lazy exports,
  export resolution tests fail.
- If a rule `.md` is added or edited without syncing its Option 2 `.mdc` twin
  (both `.claude/.cursor/rules/<name>.mdc` and `.cursor/rules/<name>.mdc` with
  strict LF line endings and no UTF-8 BOM), `test_mdc_twins.py` fails.

## Extend-Existing Before Create-New

Before creating a new command, agent, skill, or rule file, search for an
existing file that covers the topic and prefer extending it (add a section,
a table row, a bullet). Only create a new file when no existing file covers
the topic.

## Anti-Patterns

| Anti-pattern | Why wrong |
|---|---|
| Writing a command `.md` without reading `command_authoring_guide.md` | Misses registry, README, preflight validation, and testing requirements |
| Adding a command, skill, or agent without a `registry.json` entry | Breaks `test_infrastructure_consistency.py` and `inject-module-context.py` routing |
| Editing a rule `.md` without syncing both `.mdc` twins | Cursor reads `.cursor/rules/*.mdc`; the rule does not fire or drifts out of sync |
| Introducing CRLF or UTF-8 BOM in rules or `.mdc` twins | Fails `test_mdc_twins.py` and breaks Cursor frontmatter parsers |
| Creating a new rule when an existing rule covers the topic | Duplicates guidance and bloats the rule set; extend the existing rule instead |

## Portability

This rule applies to any DeepExtract workspace. The authoring guides ship with
the runtime under `.claude/docs/`, and the `.claude/{commands,agents,skills,rules}`
structure is identical across workspaces.
