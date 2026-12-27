# tool-gateway

How to work in this component. Its design is in `tool-gateway/DESIGN.md`, and what it
shares with the rest of the system is in the root `DESIGN.md`. The root `AGENTS.md`
still applies, and the module docstring in `app.py` is the map. Each line below points
at where a rule lives rather than restating it.

## Adding things

- **A module:** a `COPY` line in `tool-gateway/Dockerfile`
  (`ToolGatewayModulesAreShippedTests` fails without it), the `REFFILES` list in the
  `Makefile` (`ReffilesCoverCopySourcesTests` fails without it), the layout block in
  `README.md`, and, where it adds a layer, the `app.py` docstring, which names the
  layers rather than every module.
