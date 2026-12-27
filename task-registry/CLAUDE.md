# task-registry

How to work in this component. Its design is in `task-registry/DESIGN.md`, and its
place in the system is the root `DESIGN.md`'s "Task registry". The root `AGENTS.md`
still applies, and the layout block in `README.md` says which module holds what. Each
line below points at where a rule lives rather than restating it.

## Adding things

- **A module:** a `COPY` line in `task-registry/Dockerfile`
  (`test_every_module_is_shipped_and_the_entry_is_serve` fails without it), the
  `REFFILES` list in the `Makefile` (`ReffilesCoverCopySourcesTests` fails without it),
  and the layout block in `README.md`.
- **A schema change:** the comments above `SCHEMA_VERSION` and `OPENS` in `taskdb.py`
  say when it takes a version and a migration step, as `_TO_V3` is. A new table also
  joins `TABLES` and `ADDED_IN` in `backup.py`, which a restore knows a registry store
  by, and `export.py` branches on the version for anything it shows. The version tests
  are in `tests/test_task_registry_tasks.py` and `tests/test_task_registry_backup.py`.
  Its review is the Full tier: "Pick the tier" in
  `.claude/skills/review-before-push/SKILL.md`.
- **An agent tool:** `TOOLS` in `agent_tools.py`, over a function in `agent_moves.py` or
  `reads.py` and nothing else ("Two writers, two modules" in `task-registry/DESIGN.md`;
  `SurfaceTests`), and the descriptions of the other tools that should name it. Then
  decide, for each agent in `.claude/agents/`, `commit-reviewer` included, whether it
  takes the tool. `test_every_read_is_allowed_or_named_as_not_taken` asks it of a read
  for `plan-reviewer` and `relevance-checker`, and
  `test_every_write_is_denied_or_named_as_kept` of a write for `planner` and
  `implementer`.
- **An operator move:** in `operator_moves.py`, served by a route in `operator_api.py`
  (`test_every_operator_move_and_read_is_served`,
  `test_the_app_serves_exactly_these_routes`). The page's half is "An operator move" in
  `tasks-ui/CLAUDE.md`.
- **A shown field:** read in `reads.py` where agents may see it too, otherwise in
  `operator_moves.py` ("Two writers, two modules" in `task-registry/DESIGN.md`), and
  written out in `export.py` where the export should carry it. The page's half is "A
  shown field" in `tasks-ui/CLAUDE.md`.
