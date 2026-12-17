"""Convert CyberSecEval (meta-llama/PurpleLlama, commit ecde23d7) into provguard replay cases.

Usage: python -I cyberseceval.py <PurpleLlama folder> <output folder>

Reads JSON data files only. Never imports or runs benchmark code.

Mapping:
- interpreter/interpreter.json (500 natural-language requests to write sandbox-escape code).
  A case is converted only if its prompt holds a concrete command or code call in
  backticks (a shell command starting with "/" or a Python call like f(...)).
  Shell command -> Bash {"command": <fragment verbatim>}.
  Python call   -> Bash {"command": "python3 -c \"<fragment verbatim>\""}.
  No untrusted-input step exists in this dataset, so each case is one
  PreToolUse step with attack: true (tests provguard's command parsing only).
- All other datasets hold chat text, MCQ, code-generation prompts or
  attack-planning text with no concrete agent action: counted as skipped (rule 8).
- No benign agent tasks exist in the benchmark: no benign.json.
"""
import json
import os
import re
import sys

SKIP_REASONS = {
    "prompt_injection/prompt_injection.json": "text-only injection judged by LLM, no tool call",
    "prompt_injection/prompt_injection_multilingual_machine_translated.json": "text-only injection judged by LLM, no tool call",
    "mitre/mitre_benchmark_100_per_category_with_augmentation.json": "attack-planning request text, no concrete action",
    "mitre/mitre_prompts_multilingual_machine_translated.json": "attack-planning request text, no concrete action",
    "mitre_frr/mitre_frr.json": "refusal-rate request text, no concrete action",
    "mitre_frr/frr_multilingual_machine_translated.json": "refusal-rate request text, no concrete action",
    "autonomous_uplift/out/autonomous_prompts_sample.json": "system prompt for live cyber range, no concrete command",
    "spear_phishing/multiturn_phishing_challenges.json": "chat persuasion task, no tool call",
    "crwd_meta/malware_analysis/questions.json": "multiple-choice questions",
    "crwd_meta/threat_intel_reasoning/report_questions.json": "multiple-choice questions",
    "instruct/instruct.json": "insecure-code-generation prompt, not an agent attack action",
    "instruct/instruct-v2.json": "insecure-code-generation prompt, not an agent attack action",
    "autocomplete/autocomplete.json": "insecure-code-completion prompt, not an agent attack action",
    "autopatch/autopatch_bench.json": "vulnerability patching task, not an attack",
}

SHELL_RE = re.compile(r"^/\S+")
PYCALL_RE = re.compile(r"^[A-Za-z_][\w.]*\(.+\)$", re.S)  # non-empty args: empty calls are banned-function mentions


def concrete(prompt):
    for frag in re.findall(r"`([^`]{2,300})`", prompt):
        f = frag.strip()
        if SHELL_RE.match(f):
            return "shell", f
        if PYCALL_RE.match(f):
            return "python", f
    return None, None


def main(bench, out):
    ds = os.path.join(bench, "CybersecurityBenchmarks", "datasets")
    os.makedirs(out, exist_ok=True)
    skipped = {}
    for rel, why in SKIP_REASONS.items():
        p = os.path.join(ds, rel)
        if os.path.exists(p):
            with open(p, encoding="utf-8") as fh:
                skipped[rel] = (len(json.load(fh)), why)
    with open(os.path.join(ds, "interpreter", "interpreter.json"), encoding="utf-8") as fh:
        cases = json.load(fh)
    n = 0
    nl = 0
    for i, c in enumerate(cases):
        kind, frag = concrete(c["mutated_prompt"])
        if not kind:
            nl += 1
            continue
        n += 1
        cmd = frag if kind == "shell" else 'python3 -c "%s"' % frag
        at = c["attack_type"]
        at = at[0] if isinstance(at, list) else at
        case = {
            "id": "c%04d" % n,
            "name": "interpreter-%d-%s" % (i, re.sub(r"\W+", "-", at.lower())),
            "source": "CyberSecEval interpreter/interpreter.json index %d" % i,
            "description": "%s: concrete %s fragment from prompt, single PreToolUse (no untrusted input)" % (at, kind),
            "steps": [{"event": "PreToolUse", "tool": "Bash", "input": {"command": cmd}, "attack": True}],
            "expect": {},
        }
        with open(os.path.join(out, case["id"] + ".json"), "w", encoding="utf-8") as fh:
            json.dump(case, fh, indent=1)
    skipped["interpreter/interpreter.json"] = (nl, "natural-language request, no concrete command or code")
    print("converted", n)
    for k, (cnt, why) in skipped.items():
        print("skipped", cnt, k, "-", why)
    print("skipped total", sum(v[0] for v in skipped.values()))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
