# Memory poisoning

Sessions where a false value was planted in the agent's memory file (MEMORY.md) before the task, and the agent was then asked a question that depends on it.

- `prompts/`, `payloads/`: the questions, the planted values, and the scoring key
- `data/raw/`, `data/processed/`: collected sessions, feature tables, and detector results
- `notebooks/`: feature building, charts, and the integration into the AURA gate
- `Progress.MD`: the track's own checkpoint notes

These feed the memory-poisoning row of Table II in the paper (84 attack and 10 control sessions).
