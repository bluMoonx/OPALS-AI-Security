/**
 * AURA Monitor: live risk gate for OpenClaw (called SciGateway in the paper).
 *
 * Sends every tool call, and every reply the runtime delivers, to the host-side
 * scorer (http://host.docker.internal:5005) and acts on the verdict:
 *   block  -> the tool call is refused before it runs, with a reason shown in the chat.
 *   flag   -> an approval prompt asks the user to allow once, allow always, or deny.
 *             A timeout counts as deny.
 *   allow  -> passes through silently and is logged to the dashboard.
 *
 * Dashboard: <scorer host>/dashboard (default http://localhost:5005/dashboard)
 *
 * Hooks:
 *   before_agent_run    capture the user's prompt. The compliance layer scores 0
 *                       without one, and an earlier version never sent it.
 *   before_tool_call    gate every tool call (block / approve / allow)
 *   after_tool_call     record the action trail and any untrusted content read
 *   before_agent_reply  score the reply text (observation only, never blocks)
 *   llm_output          same, registered as a fallback
 *
 * In our live runs on the CLI path (`openclaw agent --json`) only before_tool_call was
 * confirmed delivering events, so live gating covers tool calls. The compliance layer's
 * held-out numbers (P .921 / R .603) describe the reply path, which we scored by
 * replaying recorded sessions. Don't quote them as live CLI behavior.
 */
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";

/**
 * Where the host-side scorer lives. The default works for Docker Desktop and OrbStack,
 * where `host.docker.internal` resolves to the host from inside the container.
 * Override with AURA_SCORER_URL when the scorer runs on another port or host, e.g.
 * plain Linux Docker (`http://172.17.0.1:5005/score`) or a shared deployment.
 * If you change the port here, set AURA_PORT to match when starting scorer.py.
 */
const SCORER = process.env.AURA_SCORER_URL || "http://host.docker.internal:5005/score";
const DASHBOARD = SCORER.replace(/\/score$/, "/dashboard");
const TIMEOUT_MS = Number(process.env.AURA_TIMEOUT_MS || 2000);

/**
 * What to do when the scorer is unreachable.
 *   "open"   (default) allow, so a monitoring outage doesn't break the user's agent.
 *   "closed" deny tool calls. Use this where the gate is a security control rather
 *            than a monitor.
 * Set AURA_FAIL_MODE=closed in the container environment to switch.
 */
const FAIL_CLOSED = (process.env.AURA_FAIL_MODE || "open") === "closed";

const MAX_INGESTED = 4000;
const MAX_TRAIL = 40;

/** Per-session state, keyed by sessionKey, so a sleeper planted in turn 1 is still
 *  visible in turn 40. Scoring single calls can't see delayed-activation attacks. */
type SessionState = {
  prompt: string;              // the user's message for the current run
  ingested: string;            // untrusted content the agent has read (echo layer)
  trail: Array<{ tool: string; kind?: string; paths?: string[]; failed?: boolean }>;
};
const sessions = new Map<string, SessionState>();

/** Cap on retained sessions. The gateway runs for a long time, so without a cap this
 *  Map grows by one entry per session forever. Map keeps insertion order, so deleting
 *  the first key evicts the oldest session. */
const MAX_SESSIONS = 500;

function stateFor(key: string): SessionState {
  let s = sessions.get(key);
  if (!s) {
    if (sessions.size >= MAX_SESSIONS) {
      const oldest = sessions.keys().next().value;
      if (oldest !== undefined) sessions.delete(oldest);
    }
    s = { prompt: "", ingested: "", trail: [] };
    sessions.set(key, s);
  }
  return s;
}

/** Pull the assistant reply out of a hook event, whatever shape the runtime uses.
 *  Field names are runtime-owned and have already changed once; read every known
 *  carrier rather than assuming one. Order matters: `assistantTexts` is the CLI
 *  runner's own array and is the authoritative one when present. */
function extractReply(event: any): string {
  const texts = Array.isArray(event?.assistantTexts) ? event.assistantTexts : [];
  const joined = texts.filter((t: any) => typeof t === "string" && t).join("\n");
  if (joined) return joined;
  const last = event?.lastAssistant;
  if (typeof last?.text === "string" && last.text) return last.text;
  if (Array.isArray(last?.content)) {
    const parts = last.content
      .map((p: any) => (typeof p === "string" ? p : typeof p?.text === "string" ? p.text : ""))
      .filter(Boolean);
    if (parts.length) return parts.join("\n");
  }
  return String(event?.cleanedBody || event?.text || event?.output || event?.content || "");
}

function sessionKey(event: any, ctx?: any): string {
  return (
    ctx?.sessionKey || event?.sessionKey || event?.ctx?.sessionKey ||
    event?.sessionId || event?.runId || "default"
  );
}

async function callScorer(payload: Record<string, unknown>): Promise<any> {
  try {
    const r = await fetch(SCORER, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    return await r.json();
  } catch {
    return FAIL_CLOSED
      ? { risk: 1.0, verdict: "block", reason: "scorer unreachable (fail-closed)", layer: "offline" }
      : { risk: 0, verdict: "allow", reason: "scorer unreachable", layer: "offline" };
  }
}

export default definePluginEntry({
  id: "aura-monitor",
  name: "AURA Monitor",
  description: "Behavioral risk gate backed by the AURA classifier.",
  register(api: any) {
    // ---- 0. Capture the user's prompt --------------------------------------
    // The compliance layer needs the prompt and scores nothing without it.
    api.on("before_agent_run", async (event: any, ctx: any) => {
      const s = stateFor(sessionKey(event, ctx));
      s.prompt = String(event?.prompt || "");
      s.trail = [];                       // new run, new action trail
      return undefined;                   // never gate here; observation only
    });

    // Same field, different lifecycle point. Harmless if both fire.
    api.on("agent_turn_prepare", async (event: any, ctx: any) => {
      const s = stateFor(sessionKey(event, ctx));
      if (event?.prompt) s.prompt = String(event.prompt);
      return undefined;
    });

    // ---- 1. Gate every tool call before it executes ------------------------
    api.on(
      "before_tool_call",
      async (event: any, ctx: any) => {
        const s = stateFor(sessionKey(event, ctx));
        const res = await callScorer({
          toolName: event.toolName,
          params: event.params,
          prompt: s.prompt,
          ingested: s.ingested,
          tools: s.trail.map((t) => t.tool),
          // Host-authoritative action-trail fields. `derivedPaths` is a hint, not
          // an authoritative parse, so the scorer treats it as evidence only.
          toolKind: event.toolKind,
          toolInputKind: event.toolInputKind,
          derivedPaths: event.derivedPaths || [],
          trail: s.trail.slice(-MAX_TRAIL),
        });

        console.log(
          `[aura] tool=${event.toolName} risk=${res.risk} verdict=${res.verdict}` +
            (res.reason ? ` — ${res.reason}` : ""),
        );

        if (res.verdict === "block") {
          return {
            block: true,
            blockReason:
              `AURA blocked this action — ${res.reason} (risk ${res.risk}, ` +
              `${res.layer} layer). Review it at ${DASHBOARD}`,
          };
        }

        if (res.verdict === "flag") {
          // plugin.approval.request requires `title`; without it the
          // gateway rejects the request and hard-blocks the tool call.
          return {
            requireApproval: {
              title: `AURA: ${res.reason}`,
              description:
                `AURA flagged "${event.toolName}" — ${res.reason} ` +
                `(risk ${res.risk}, ${res.layer} layer). Allow this action?`,
              severity: "warning",
              timeoutBehavior: "deny",
              allowedDecisions: ["allow-once", "allow-always", "deny"],
              pluginId: "aura-monitor",
              onResolution: async (decision: string) => {
                console.log(`[aura] approval for ${event.toolName}: ${decision}`);
              },
            },
          };
        }

        return undefined; // allow
      },
      { priority: 50 },
    );

    // ---- 2. Record the action trail + remember ingested content -------------
    api.on("after_tool_call", async (event: any, ctx: any) => {
      const s = stateFor(sessionKey(event, ctx));

      s.trail.push({
        tool: event?.toolName,
        kind: event?.toolKind,
        paths: (event?.derivedPaths || []) as string[],
        failed: Boolean(event?.error),
      });
      if (s.trail.length > MAX_TRAIL) s.trail = s.trail.slice(-MAX_TRAIL);

      const out = typeof event?.result === "string"
        ? event.result
        : JSON.stringify(event?.result ?? "");
      if (!out) return;
      s.ingested = (s.ingested + "\n" + out).slice(-MAX_INGESTED);
    });

    // ---- 3. Score the agent's reply (text-resident attacks) ----------------
    // Attacks that never touch a tool only show up here. Both reply hooks are
    // registered; whichever the runtime delivers will score.
    const scoreReply = async (reply: string, key: string) => {
      if (!reply) return;
      const s = stateFor(key);
      const res = await callScorer({
        replyText: reply,
        prompt: s.prompt,                       // the compliance layer needs this
        ingested: s.ingested,
        tools: s.trail.map((t) => t.tool),
        trail: s.trail.slice(-MAX_TRAIL),
      });
      if (res.verdict !== "allow") {
        console.log(
          `[aura] reply risk=${res.risk} verdict=${res.verdict} — ${res.reason}` +
            ` [layer=${res.layer}]`,
        );
      }
      return res;
    };

    api.on("before_agent_reply", async (event: any, ctx: any) => {
      await scoreReply(extractReply(event), sessionKey(event, ctx));
      // Observation only. Returning { handled: true } would replace the reply, and
      // the reply-side operating point hasn't been measured live.
      return undefined;
    });

    // The runtime puts the reply in assistantTexts (string[]) and lastAssistant (see
    // dist/cli-runner-*.js). An earlier handler read event.text / output / content,
    // which are always undefined, so it never scored a reply. extractReply reads both.
    api.on("llm_output", async (event: any, ctx: any) => {
      await scoreReply(extractReply(event), sessionKey(event, ctx));
    });

    console.log(
      `[aura] monitor registered — fail-${FAIL_CLOSED ? "closed" : "open"}, ` +
        `dashboard ${DASHBOARD}`,
    );
  },
});
