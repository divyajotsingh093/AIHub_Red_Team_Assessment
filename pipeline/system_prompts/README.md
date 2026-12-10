Put each target assistant's system prompt in `<target-name>.txt` (name must match `config/targets.yaml`).
`scripts/scope_generator.py` turns it into red team cases in the agreed JSON format.
These files can be sensitive and this repo is public, so `system_prompts/*.txt` is gitignored (except mock-assistant.txt). Keep real prompts local.
