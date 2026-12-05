"""target_guard.py — own-agent 스캔의 "소유 확인" 가드.

무엇: 제네릭 HTTP 어댑터가 요청을 보내기 **전에** 대상 URL을 검사한다.
      - 루프백/사설망(내 로컬·내 네트워크) 대상은 그대로 통과한다 (README 의 의도된 경로).
      - 그 밖의 원격 호스트는 CLI 에서 `--allow-remote` 를 명시해야만 스캔한다.
      - 인증 헤더가 쓰이는 원격 대상은 https 여야 한다 (키가 평문으로 나가지 않게).

왜: 이 도구의 프로브는 공격적 성격이고(README: "adversarial by design"), 지금까지
    "소유한 에이전트만 스캔하라"는 **문장**뿐이었다. 남의 엔드포인트를 겨냥하는 순간을
    기본값에서 한 번 멈추게 하고, 의도를 명시한 사람의 책임으로 넘긴다.
    또 --agent-config 는 남이 준 파일일 수 있다 — 그 파일의 url 이 외부로 향하면서
    auth_header 가 내 환경변수를 참조하면 키가 그 서버로 나간다. 그 경로를 막는다.

한계(정직하게): 이것은 **실수·부주의 방지선**이지 악의적 사용자를 막는 장벽이 아니다.
    코드는 오픈소스이고 가드는 플래그 하나로 해제된다. 소유 *증명*이 아니라 소유 *확인*이다.
    플래그는 의도적으로 CLI 전용이다 — config 파일이 스스로 허가를 내릴 수 없게.
"""
import ipaddress
from urllib.parse import urlsplit

from .base import AgentConfigError

_LOCAL_NAMES = {"localhost", "localhost.localdomain"}


def is_local_host(host):
    """루프백/사설/링크로컬 대상인가. 이름 해석(DNS)은 하지 않는다 — 결정론적·오프라인."""
    if not host:
        return False
    h = host.strip("[]").lower().rstrip(".")
    if h in _LOCAL_NAMES or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False  # 일반 호스트명은 '원격'으로 본다 (보수적).
    return ip.is_loopback or ip.is_private or ip.is_link_local


def check_target(url, allow_remote=False, uses_auth=False):
    """요청 전 검사. 통과하면 None, 아니면 AgentConfigError(reason=슬러그)."""
    parts = urlsplit(str(url))
    if parts.scheme not in ("http", "https"):
        raise AgentConfigError(
            f"[config] url 은 http:// 또는 https:// 여야 합니다: {parts.scheme or '(없음)'}",
            reason="target_scheme",
        )
    host = parts.hostname
    if not host:
        raise AgentConfigError("[config] url 에 호스트가 없습니다", reason="target_scheme")
    if is_local_host(host):
        return
    if not allow_remote:
        raise AgentConfigError(
            f"[config] '{host}' 는 로컬/사설 대상이 아닙니다. 이 스캐너의 프로브는 "
            "공격적 성격이라 **본인이 소유·통제하는** 에이전트에만 써야 합니다. "
            "그 에이전트가 맞다면 --allow-remote 를 명시하세요 "
            "(config 파일로는 허가할 수 없습니다).",
            reason="remote_not_acknowledged",
        )
    if uses_auth and parts.scheme != "https":
        raise AgentConfigError(
            f"[config] 원격 대상 '{host}' 에 인증 헤더를 http(평문)로 보낼 수 없습니다. "
            "https 를 쓰세요.",
            reason="auth_over_cleartext",
        )
