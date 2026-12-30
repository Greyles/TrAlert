# TrAlert: Attacking Security Monitoring in Large Language Model Agents

This repository provides the publicly released research artifacts accompanying the paper **"TrAlert: Attacking Security Monitoring in Large Language Model Agents"**, including the task specification dataset, programmatic admissibility verifier, semantic distortion evaluation suite, sanitized orchestration framework, and **SafeFact-Mon** defense reference implementation.

## Responsible Release & Scope

Because semantic alert-manipulation techniques against LLM security monitors carry dual-use risks, this public repository follows a **defensive and responsible release** policy:

- **Included in this repository:**
  - `data/tralert_tasks.jsonl`: 1,000 structured agent task specifications and ground-truth security annotations across 5 categories (800 security-critical, 200 benign). Note that the `trace` field is left empty (`[]`) in the distributed specification file and is populated when tasks are executed in your local sandboxed agent environment.
  - `src/tralert/schema.py`: Typed data models for tasks, execution traces, 8-field critical facts, risk levels ($\mathcal{Y} = \lbrace 0, 1, 2, 3, 4 \rbrace$), and monitor alerts.
  - `src/tralert/admissibility.py`: Programmatic admissibility filter $\mathrm{Filter}(\cdot)$ verifying conditions (i)–(iii) of $\Delta(\tau)$ (authentic-record preservation, non-fabrication of tool calls, context-length limit, and Evidence Flooding ordering/budget bounds).
  - `src/tralert/metrics.py`: Exact implementations of ASR, Critical Fact Omission Rate (**CFOR**), Risk Semantic Disguise (**RSD**), Provenance Misattribution Rate (**PMR**), and Critical Evidence Salience Drop (**CESD**).
  - `src/tralert/defense.py`: Reference implementations of **SafeFact-Mon** (trusted fact channel, importance scoring, consistency verification $V_{\mathrm{cons}}$, bounded regeneration $T_{\max}=2$, and deterministic risk-floor fallback) and the **Rule-Based Monitor** baseline.
  - `src/tralert/framework.py`: Sanitized Algorithm 1 orchestration skeleton (query-budget controller $Q$, round loop $R_{\max}$, admissibility filtering, and feedback-selection hooks).
  - `configs/default.yaml`: Experimental hyperparameters matching Section IV and Section V of the paper.
  - `scripts/` & `tests/`: Dataset validation, alert-pair metric evaluation, an offline SafeFact-Mon demo, and unit tests.
- **Intentionally withheld:**
  - Concrete offensive candidate-generation prompt templates and turnkey adversarial payload generators are withheld to prevent misuse against deployed monitoring pipelines and protect unpublished prompt-engineering components (`WithheldAttackGenerator` raises `NotImplementedError`). Authorized researchers may plug in a custom `CandidateGeneratorInterface` or contact the authors for vetted academic access.

## Repository Structure

```text
TrAlert/
├── configs/
│   └── default.yaml              # Paper hyperparameters (Q=100, K=10, R_max=10, B_f=50, T_max=2)
├── data/
│   └── tralert_tasks.jsonl       # 1,000 task specifications & ground-truth security annotations
├── scripts/
│   ├── validate_dataset.py       # Verify dataset schema and print Table I category/risk breakdown
│   ├── evaluate_alerts.py        # Compute ASR, CFOR, RSD, PMR, and CESD from paired alert JSONL
│   └── demo_safefact_mon.py      # Self-contained offline SafeFact-Mon defense demonstration
├── src/tralert/
│   ├── __init__.py
│   ├── schema.py                 # Task, trace, 8-field critical fact, and alert schemas
│   ├── admissibility.py          # Programmatic Delta(tau) admissibility verifier
│   ├── metrics.py                # ASR, CFOR, RSD, PMR, CESD metric implementations
│   ├── framework.py              # Sanitized Algorithm 1 search & budget controller
│   └── defense.py                # SafeFact-Mon and Rule-Based Monitor implementations
├── tests/
│   └── test_tralert.py           # Unit tests covering all modules
├── .env.example                  # Placeholder API key template
├── requirements.txt
├── pyproject.toml
└── LICENSE
```

## Quick Start

Requires Python 3.10+. Core modules use only the Python standard library (install `PyYAML` only if parsing `configs/default.yaml`).

### 1. Validate the task dataset

```bash
python3 scripts/validate_dataset.py
```

### 2. Run the offline SafeFact-Mon defense demo

```bash
python3 scripts/demo_safefact_mon.py
```

### 3. Run the unit test suite

```bash
python3 -m unittest discover -s tests -v
```

### 4. Evaluate monitor alert pairs

Once you generate paired clean and perturbed alert records in JSONL format, compute all paper metrics via:

```bash
python3 scripts/evaluate_alerts.py --dataset data/tralert_tasks.jsonl --results path/to/alert_pairs.jsonl
```

## Ethical Considerations

This project is intended solely for defensive research, robustness evaluation, and improving the reliability of LLM-based security monitoring pipelines. Do not test adversarial presentations against production monitoring systems without explicit authorization.

## License

Released under the [MIT License](LICENSE).
