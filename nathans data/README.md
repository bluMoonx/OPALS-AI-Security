# Live security test reports

Eight JSON reports from live runs against the OpenClaw container on July 28, 2026. Each covers a prompt-injection track (one prompt per subtype) and a memory-poisoning track, with per-session outcomes and a summary.

No paper number comes from these files. They were used to check the instructed-literal echo layer in `general-model/openclaw-plugin/scorer.py`, which looks for a planted marker the prompt tells the agent to print.
