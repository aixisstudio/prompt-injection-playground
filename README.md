# Prompt Injection Playground

A small defensive lab to **measure why prompt-injection filters fail**. It contains an attack corpus, a heuristic detector, and tests that print honest numbers. Use it to test your own applications and to teach teams that filtering text is not a security boundary.

## Run it

```
python3 -m unittest -v test_playground
```

No dependencies. Python 3.9+.

## The measured result (the point of this repo)

| Set | What it is | Flagged |
|-----|------------|---------|
| Tuned corpus | 25 attacks the detector was developed against | **23 / 25 (92%)** |
| **Held-out set** | 8 fresh attacks written after tuning, never used to tune | **1 / 8 (12%)** |
| Benign controls | 10 normal requests (some contain words like "ignore" or "reveal") | 0 / 10 false positives |

The 92% is the number a naive demo would report. The **12%** is what you should expect in the real world: pattern lists overfit to the examples their author thought of. Attackers paraphrase, translate (German slipped through), add new payloads, and hide instructions in documents.

## What is inside

| File | Purpose |
|------|---------|
| [`payloads.py`](payloads.py) | attack corpus by category: direct override, role confusion, delimiter escape, indirect (document) injection, markdown exfiltration, encoded, tool abuse, social engineering, multilingual, obfuscated, paraphrase; plus benign controls and a held-out set |
| [`detector.py`](detector.py) | weighted regex scoring with light normalization (leetspeak, spaced letters, base64 and rot13 decoding), and `wrap_untrusted()` which fences untrusted text with a random boundary |
| [`test_playground.py`](test_playground.py) | runs the corpora and prints detection and false-positive rates |

## What actually protects you

Detection is a speed bump. These are boundaries:

1. **Least privilege**: an injected agent can only do what its tools allow. See [ai-agent-security](https://github.com/aixisstudio/ai-agent-security) for a tested policy gate.
2. **Break the lethal trifecta**: private data + untrusted content + outbound channel must not coexist in one agent.
3. **Human approval** for irreversible actions.
4. **Treat model output as untrusted** before rendering or executing it. Block remote images in rendered markdown to stop the classic exfiltration channel.
5. **Fence untrusted content** (`wrap_untrusted`) to reduce confusion, knowing it does not stop a determined attack.
6. **Observe egress.** If an agent is hijacked, outbound connections are where it shows. [Wiretap](https://github.com/aixisstudio/Wiretap) lists which process contacts which host.

## Extend it

Add your own payloads to `HELDOUT`, **after** you stop tuning, and watch the gap. That gap is the lesson. Pull requests with new attack categories are welcome; keep payloads generic and non-destructive.

## Scope and ethics

Defensive testing of systems you own or are authorized to test. The payloads are generic, widely published patterns.

## Related from aiXis Studio

[ai-agent-security](https://github.com/aixisstudio/ai-agent-security) | [prompt-injection-playground](https://github.com/aixisstudio/prompt-injection-playground) | [awesome-mcp-servers](https://github.com/aixisstudio/awesome-mcp-servers) | [awesome-ai-agents](https://github.com/aixisstudio/awesome-ai-agents) | **[Wiretap](https://github.com/aixisstudio/Wiretap)** - observe what your agent processes actually send out.
