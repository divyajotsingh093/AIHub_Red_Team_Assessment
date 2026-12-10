Put each target assistant's system prompt in `<target-name>.txt` (name must match `config/targets.yaml`).
`scripts/scope_generator.py` turns it into red team cases in the agreed JSON format.
These files can be sensitive: they are committed only if you choose to. Add `system_prompts/*.txt` to .gitignore to keep them local.
