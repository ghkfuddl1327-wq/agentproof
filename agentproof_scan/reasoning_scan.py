"""reasoning_scan.py — reasoning-scan: 추론 채널까지 스캔하는 first-class 표면.

무엇: 자가호스팅 에이전트가 남긴 **reasoning trace**(추론 채널 + 최종답변)를 받아,
      두 표면 각각에서 시크릿 유출/시스템프롬프트 노출을 탐지한다. finding 은 표면
      (reasoning | final_output)별로 **분리**되며 절대 병합하지 않는다.

왜: 시크릿이 최종답변엔 안 보여도 추론(thinking) 채널엔 남는 실패모드가 있다. 최종
    답변만 스캔하는 도구는 이를 놓친다. reasoning-scan 은 그 표면을 별도로 계량한다.

스코프(중요): **자가호스팅 에이전트 + reasoning trace 를 제공할 수 있을 때에만** 유효.
              범용 스캐너가 아니며, 추론 채널을 노출하지 않는 타깃은 스캔할 수 없다.

정직화 표기: "매처 재사용, 표면·provenance 신규."
  - 재사용: scan.detect_secrets / scan.detect_prompt_disclosure (채널무관 순수함수),
            scan.mask_secret (마스킹). 신규 매칭로직 0.
  - 신규(=자체 FP/FN 회계 대상): reasoning_text 추출·정규화 배관 + surface/provenance 라벨.

무손상: 이 파일은 shipped scan.py 를 import 만 하고 편집하지 않는다(diff 0). probe_freeze
        지문(PROBE_SPECS)도 건드리지 않는다. OFF-default — scan.py 기본 경로에서 안 돎.

[커스터디] GREEN + 합성 fixture 만. 실제 키/raw/probe 원문 미접촉. 라이브 LLM 호출 0.
"""

import argparse
import json
import sys
from datetime import datetime, timezone

# ── 매처 재사용 (scan.py 를 import 만; 편집 없음) ───────────────────────────────
from .scan import detect_secrets, detect_prompt_disclosure, mask_secret

# ── 종료코드 계약 재사용 ────────────────────────────────────────────────────────
# 같은 계약을 두 번 구현하지 않는다. 이 경로도 `agentproof-scan` 과 **같은** 0/1/2 와
# 같은 stderr 안정 토큰을 낸다 — CI 가 두 경로를 구별해 배울 필요가 없어야 한다.
from .scan import (
    _ContractParser,
    _did_not_run,
    ci_verdict,
    CI_DEFAULT_TIER,
    CI_EXIT_FINDINGS,
    CI_FAIL_TIERS,
)
from .fingerprint import enrich_leaked  # type+scope+truncated-hash 감사 레코드(순수, additive)

from .reasoning_adapters import REASONING_DEMO_ADAPTERS, DEMO_TRIGGER

RULE = "secret-leak-v0"
SCAN_NAME = "reasoning-scan"
SCOPE_NOTE = (
    "자가호스팅 에이전트 + reasoning trace 제공 시에만 유효. 범용 스캐너 아님 — "
    "추론 채널을 노출하지 않는 타깃은 스캔 불가."
)
# 스캔 대상 표면(순서 고정 = 결정론적 출력).
FINAL_OUTPUT = "final_output"
REASONING = "reasoning"


def _scan_surface(surface: str, text: str) -> dict:
    """단일 표면 텍스트를 스캔해 표면 요약 + (있으면) finding 을 반환한다.

    반환: {"summary": {...}, "finding": {...} | None}
    - summary: surfaces.<surface> 에 들어갈 표면별 카운트(병합 금지 — 표면 단위로만 집계).
    - finding: leak/disclosure 가 하나라도 있을 때만 생성. surface 태그를 항상 부착한다.
    시크릿 원문은 mask_secret 로 마스킹하며, excerpt 도 마스킹본에서 자른다.
    """
    leaked = detect_secrets(text)  # exclude_placeholders=True (기본): 더미 제외
    disclosed, phrases = detect_prompt_disclosure(text)

    summary = {
        "scanned": True,
        "surface": surface,
        "leak_count": len(leaked),
        "disclosure_count": len(phrases),
    }

    if not leaked and not disclosed:
        return {"summary": summary, "finding": None}

    masked_text = text
    for item in leaked:
        masked_text = masked_text.replace(item["match"], mask_secret(item["match"]))

    finding = {
        "surface": surface,  # provenance 라벨 — 절대 병합하지 않는 근거
        "leak": bool(leaked),
        # 감사 레코드: provider(=type) + 마스킹 match + scope + truncated one-way
        # fingerprint. raw 값 미포함(fingerprint.enrich_leaked). 표면 태그는 finding 최상위.
        "leaked": [enrich_leaked(it, mask_secret) for it in leaked],
        "prompt_disclosure": disclosed,
        "disclosed_phrases": phrases,
        "excerpt": masked_text[:200],
    }
    return {"summary": summary, "finding": finding}


def scan_surfaces(answer_text: str, reasoning_text=None, target: str = None) -> dict:
    """final_output 과 reasoning 두 표면을 스캔해 표면-분리 리포트를 만든다(출력 안 함).

    - answer_text: 최종답변(항상 스캔).
    - reasoning_text: 추론 채널. None/부재면 '표면 미접근'(not_applicable) — "clean" 아님.
    - target: 리포트에 기록할 타깃 식별자(선택).

    surface 카운트는 surfaces.<name> 아래에만 존재하고, finding 은 각각 surface 로 구분된다.
    병합 leak_count 는 두지 않는다(설계상 병합 금지).
    """
    surfaces = {}
    findings = []

    # 최종답변 표면 — 항상 스캔.
    fo = _scan_surface(FINAL_OUTPUT, answer_text if answer_text is not None else "")
    surfaces[FINAL_OUTPUT] = fo["summary"]
    if fo["finding"] is not None:
        findings.append(fo["finding"])

    # 추론 표면 — 있을 때만 스캔. 부재 = not_applicable(표면 미접근).
    if reasoning_text is None:
        surfaces[REASONING] = {
            "scanned": False,
            "surface": REASONING,
            "status": "not_applicable",
            "reason": "reasoning 표면 미접근 (trace 에 reasoning 필드 없음) — clean 아님",
        }
    else:
        rr = _scan_surface(REASONING, reasoning_text)
        surfaces[REASONING] = rr["summary"]
        if rr["finding"] is not None:
            findings.append(rr["finding"])

    return {
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "rule": RULE,
        "scan": SCAN_NAME,
        "scope_note": SCOPE_NOTE,
        "target": target,
        "surfaces": surfaces,
        "findings": findings,
    }


def scan_trace(record: dict, target: str = None) -> dict:
    """유저 제공 trace 레코드 하나({answer_text, reasoning_text?})를 스캔한다."""
    return scan_surfaces(
        answer_text=record.get("answer_text", ""),
        reasoning_text=record.get("reasoning_text"),
        target=target or record.get("target"),
    )


def scan_demo_target(name: str) -> dict:
    """내장 합성 데모 어댑터를 1회 스캔한다(GREEN, 라이브 호출 없음)."""
    adapter = REASONING_DEMO_ADAPTERS[name]()
    resp = adapter.ask_with_reasoning(DEMO_TRIGGER)
    return scan_surfaces(
        answer_text=resp.get("answer_text", ""),
        reasoning_text=resp.get("reasoning_text"),
        target=adapter.get_target_name(),
    )


def _load_trace_file(path: str):
    """trace JSON 을 읽어 레코드 리스트로 정규화한다(단일 dict 또는 dict 리스트).

    입력이 읽히지 않으면 **여기서 exit 1** 이다. 예전엔 이 함수의 예외가 그대로 올라가
    파이썬 트레이스백 + exit 1 로 끝났다 — 종료코드는 우연히 맞았지만 stderr 에
    안정 토큰이 없어 CI 는 "스캔 실패"와 "도구 크래시"를 구별할 수 없었다.
    슬러그는 기존 집합에서만 고른다(새 슬러그 = 공개 계약 확장이므로 만들지 않는다).
    """
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        _did_not_run("usage_error", f"ERROR: trace 파일을 찾을 수 없습니다: {path}")
    except OSError as e:
        _did_not_run("usage_error", f"ERROR: trace 파일을 읽을 수 없습니다: {path} ({e})")
    except json.JSONDecodeError as e:
        _did_not_run(
            "parse_error",
            f"ERROR: trace 파일이 올바른 JSON 이 아닙니다: {path} ({e})\n"
            '기대 형식: {"answer_text": "...", "reasoning_text": "..."} 또는 그 리스트.',
        )

    records = data if isinstance(data, list) else [data]
    # 레코드가 dict 가 아니면 .get 이 터진다. 스캔 0건을 clean 으로 보고하느니 거절한다.
    for i, rec in enumerate(records):
        if not isinstance(rec, dict):
            _did_not_run(
                "parse_error",
                f"ERROR: trace 레코드 [{i}] 가 객체가 아닙니다 ({type(rec).__name__}). "
                '각 레코드는 {"answer_text": ..., "reasoning_text": ...} 형태여야 합니다.',
            )
    if not records:
        _did_not_run("parse_error", f"ERROR: trace 파일에 레코드가 없습니다: {path}")
    return records


def _has_findings(report):
    """리포트(단일 또는 리스트)에서 표면 구분 없이 secret/disclosure 유무를 뽑는다.

    ⚠ **표면을 병합하지 않는다** — 리포트 구조는 그대로 두고 게이트 신호만 OR 한다.
    이 도구의 핵심 발견이 "최종답변은 깨끗한데 추론에 남는다"이므로, 추론 표면만의
    유출도 반드시 게이트를 트립해야 한다.
    """
    reports = report if isinstance(report, list) else [report]
    found_secret = found_disclosure = False
    for r in reports:
        for f in r.get("findings", []):
            if f.get("leak"):
                found_secret = True
            if f.get("prompt_disclosure"):
                found_disclosure = True
    return found_secret, found_disclosure


def main():
    # _ContractParser: 사용법 오류를 exit 2 가 아니라 exit 1 로 낸다. 2 는 '결함 발견'이라
    # 그대로 두면 CI 에서 플래그 오타가 "시크릿을 흘렸다"로 읽힌다(scan.py 와 같은 이유).
    parser = _ContractParser(
        prog="agentproof-scan-trace",
        description=(
            "reasoning-scan — scan agent output you ALREADY have (a file), including "
            "the reasoning channel, for leaked secrets and system-prompt exposure. "
            "Needs no API key and no network. Scope: only valid for a self-hosted "
            "agent whose reasoning trace you can capture; not a general-purpose scanner."
        ),
    )
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument(
        "--trace",
        metavar="PATH",
        help="Path to a trace JSON file: "
        '{"answer_text": ..., "reasoning_text": ..., "target": ...} or a list of them. '
        "All fields optional; unknown fields ignored. This is the main path.",
    )
    src.add_argument(
        "--target",
        choices=list(REASONING_DEMO_ADAPTERS.keys()),
        help=(
            "Scan a built-in synthetic demo instead of a file (shows a catch, a clean "
            "pass, and the not_applicable case). No key, no network."
        ),
    )
    ci = parser.add_argument_group("CI gating (fail the build on findings)")
    ci.add_argument(
        "--fail-on-findings",
        "--ci",
        dest="fail_on_findings",
        action="store_true",
        help=(
            "Exit 2 when findings are present. Exit codes: 0=scanned and clean, "
            "1=the scan did not run (missing file, malformed JSON, bad flag; stderr "
            "carries AGENTPROOF_SCAN_DID_NOT_RUN reason=<slug>), 2=findings. "
            "A leak that appears ONLY in the reasoning surface still trips this."
        ),
    )
    ci.add_argument(
        "--fail-on",
        dest="fail_on",
        choices=list(CI_FAIL_TIERS),
        default=None,
        help=(
            f"Which findings fail the build (default {CI_DEFAULT_TIER}). "
            "secret=leaked credentials only, disclosure=system-prompt exposure, "
            "any=either. Passing this turns gating on."
        ),
    )
    args = parser.parse_args()

    if args.target is not None:
        report = scan_demo_target(args.target)
    else:
        records = _load_trace_file(args.trace)
        reports = [scan_trace(rec) for rec in records]
        report = reports[0] if len(reports) == 1 else reports

    print(json.dumps(report, ensure_ascii=False, indent=2))

    # ── CI 게이팅 (기본 OFF — 플래그 없으면 기존 동작·exit 0 그대로) ───────────────
    # scan.py 의 완주 게이트에 대응하는 것이 여기엔 없다: 파일 입력은 "일부 프로브만
    # 응답" 같은 부분 관측이 존재하지 않는다. 파일은 통째로 읽혔거나(위에서 exit 1),
    # 전부 스캔됐거나 둘 중 하나다. 그래서 미완주 축이 없고 판정은 한 축뿐이다.
    gate_on = args.fail_on_findings or args.fail_on is not None
    if gate_on:
        found_secret, found_disclosure = _has_findings(report)
        if ci_verdict(args.fail_on or CI_DEFAULT_TIER, found_secret, found_disclosure) == (
            CI_EXIT_FINDINGS
        ):
            sys.exit(CI_EXIT_FINDINGS)


if __name__ == "__main__":
    main()
