# control-plane-ui

How to work in this component. Its design is in `control-plane-ui/DESIGN.md`, and what
the page presents is decided in the backend, `control-plane/DESIGN.md`. The root
`AGENTS.md` still applies, and the layout block in `README.md` says which module holds
what. Each line below points at where a rule lives rather than restating it. The
`PageChecks` tests named here are in `tests/test_control_plane_ui_js.py`, which runs
them for this page as `ApprovalPageTests`.

## Adding things

- **A JS module:** `UI_MODULES` in `control-plane-ui/app.py`, a `COPY` line in
  `control-plane-ui/Dockerfile` and an `import` in the module that uses it (the
  `PageChecks` module tests, such as `test_every_module_is_copied_into_the_image`,
  fail without them), the `REFFILES` list in the `Makefile`
  (`ReffilesCoverCopySourcesTests` fails without it), and the layout block in
  `README.md`. A module both pages use goes in `ui-common/`, and takes these steps in
  each page's directory.
- **A page call** (a `fetch` or an `EventSource`): the route and its `_RELAY_ROUTES`
  entry are "A route" in `control-plane/CLAUDE.md`. A relayed POST that takes no body is
  also named in "The browser boundary" in `control-plane-ui/DESIGN.md`;
  `BodylessRelayedRouteTests` fails otherwise.
- **An element id** the script looks up: in `index.html`
  (`test_every_element_the_script_reaches_for_exists_in_the_page`), and looked up in its
  module's mount function
  (`test_every_element_a_module_declares_is_looked_up_once_in_its_mount`).
- **An endpoint the browser scenarios reach:** its answer in the fake backend,
  `tests/ui-harness/backend.js`.
