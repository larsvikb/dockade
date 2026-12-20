- **YAML parses with yamllint's interpreter.** The system `python3` has no `yaml`
  module: the paved-road tools are pipx-isolated from it. To parse YAML, run
  `~/.local/share/pipx/venvs/yamllint/bin/python`, which has PyYAML, or `yamllint`
  itself to check a file.
