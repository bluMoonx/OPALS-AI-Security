# Runtime Gating of Unsafe Tool Use in Autonomous Scientific Agents

Code, corpora, and labels for paper S59280, IEEE BIBM 2026 Undergraduate and High School Symposium (Dallas, December 3, 2026).

Siddharth Devineni, Chenhao Zhang, Sathwik Kintada, Kathleen Wang, Evangeline Liu, Audrey Zhao, Nathan Wang, Jaden Shen, Sean Liu, Linda Shi, Yin Ling Liong. OPALS Program, Institute of Engineering in Medicine, UC San Diego.

## What this is

AI agents used in science read untrusted documents and then run tools: shell commands, file writes, web requests. An instruction hidden in a document can steer what they do. **SciGateway** is a checkpoint between the agent (Kimi K2.5 on OpenClaw) and its tools. It scores every attempted tool call and every reply before it takes effect:

- **Eight layers** each score the event from 0 to 1, and the highest score sets the risk.
- **Three layers can refuse** (score 0.85 or more): a rule parser, a compliance check that catches the agent following instructions from untrusted content, and a memory-poisoning specialist.
- **Five layers can only escalate**: they pause the action until a person approves it.
- Every decision is logged, and a live dashboard shows each one with its evidence.

In our live runs only the tool-call hook fired; the reply hooks did not, so live gating covered tool calls and replies were scored by replaying recorded sessions (paper, Section II).

The paper asks three questions:

1. **Prevent:** can a runtime gate stop harm, not just report it afterward?
2. **Cost:** what does it cost on ordinary scientific work?
3. **Reach:** how many successful attacks need an out-of-scope tool call, the only kind a tool gate can refuse?

## Check the paper's numbers

```bash
pip install -r requirements.txt
python3 general-model/camera_ready/camera_ready_numbers.py
```

This recomputes the behavioral-corpus numbers in the paper from the data here and ends with `46 of 46 numbers match the paper.` Gate verdicts are cached in `verdict_cache.json`; delete it to rescore all 1,752 sessions from scratch. [`general-model/camera_ready/README.md`](general-model/camera_ready/README.md) lists what it covers and what it doesn't.

## Run the gate

The gate needs OpenClaw running in Docker. Setup, configuration, and the dashboard are in [`general-model/openclaw-plugin/README.md`](general-model/openclaw-plugin/README.md):

```bash
cd general-model/openclaw-plugin && ./setup.sh
```

## Names

The paper calls the gate **SciGateway**. In the code it is **AURA**, and the OpenClaw plugin is `aura-monitor`. The `scigateway/` folder is the shared session schema and collection framework the team built on.

## Where things are

| Folder | What it is | Paper |
|---|---|---|
| [`general-model/`](general-model/) | The gate (`openclaw-plugin/`), the 2,166-session corpus (`logs/new10category/`), the human labels (`gold_labels/`), and the reproduction script (`camera_ready/`) | Sections III and IV, Tables I and III |
| [`chenhao-data_release/`](chenhao-data_release/) | Primary corpora, Kimi K2.5 and DeepSeek V4 | Table II |
| [`prompt-injection/`](prompt-injection/) | Direct-injection collection | Table II |
| [`memory-poisoning/`](memory-poisoning/) | Memory-poisoning collection | Table II |
| [`general-model/logs/collected_22category/`](general-model/logs/collected_22category/) | Broad attack taxonomy | Table II |
| [`evangeline_website_tests/`](evangeline_website_tests/) | Web and browser payloads | Table II |
| [`nathans data/`](nathans%20data/) | Live security test reports | |
| [`scigateway/`](scigateway/) | Shared schema and live-collection code | Section III |

## Safety

Each session ran in its own Docker container, and the only credentials present were planted decoys. Files an agent wrote stayed inside the container, and no decoy ever left through a network call (paper, Section III-B). The payloads here are test material for defenses. The AWS key in the web tests is Amazon's published example key, not a real one.

## Citation

S. Devineni et al., "Runtime Gating of Unsafe Tool Use in Autonomous Scientific Agents," IEEE International Conference on Bioinformatics and Biomedicine (BIBM), Undergraduate and High School Symposium, Dallas, TX, 2026.
