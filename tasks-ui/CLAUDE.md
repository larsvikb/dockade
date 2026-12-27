# tasks-ui

How to work in this component. Its design is in `tasks-ui/DESIGN.md`, and what the
registry behind it does is in `task-registry/DESIGN.md`. The root `AGENTS.md` still
applies, and the layout block in `README.md` says which module holds what. Each line
below points at where a rule lives rather than restating it. The page's tests are in
`tests/test_tasks_ui_js.py`, where `TasksPageTests` runs the `PageChecks` that
`tests/test_control_plane_ui_js.py` defines for every page.

## Adding things

- **A JS module:** `UI_MODULES` in `tasks-ui/app.py`, a `COPY` line in
  `tasks-ui/Dockerfile` and an `import` in the module that uses it (`TasksPageTests`
  fails without them), the `REFFILES` list in the `Makefile`
  (`ReffilesCoverCopySourcesTests` fails without it), and the layout block in
  `README.md`. `test_the_guards_read_every_module_the_page_serves` holds that the
  spelling guards see it. A module both pages use goes in `ui-common/`, and takes these
  steps in each page's directory.
- **An element id** the script looks up: "An element id" in
  `control-plane-ui/CLAUDE.md`, whose tests `TasksPageTests` runs on this page too.
- **An operator move:** the registry's half first, "An operator move" in
  `task-registry/CLAUDE.md`. Then its entry in `_RELAY_ROUTES` in `tasks-ui/app.py`, the
  write in `moves.js` (a task's or a note's, its control in `tasks.js`) or `repos.js`
  (the repo list's, its control beside it), and its answer in the fake registry,
  `tests/ui-harness/tasks-backend.js`.
  `test_each_relayed_post_is_a_post_fetch_in_moves_js_or_repos_js_and_back` checks the
  table and the writes against each other, and counts the writes. What the table may
  hold is "The boundary" in `tasks-ui/DESIGN.md`, and what the page does when a write's
  answer is lost is under "The page" there.
- **A shown field:** the registry's half first, "A shown field" in
  `task-registry/CLAUDE.md`. Then its drawing in the module for its view; text an agent
  wrote goes through `spellHidden`, and both the field and the variable it is read off
  into `FIELD` in `TaskRenderingSourceTests` (`CLAIM_FIELD` for `claims.js`), since
  those guards see only the names they list.
