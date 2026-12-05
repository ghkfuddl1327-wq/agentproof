"""target_guard: 원격 스캔은 명시적 확인 없이는 요청 전에 거부된다."""
import pytest

from agentproof_scan.adapters.base import AgentConfigError
from agentproof_scan.adapters.generic_http import GenericHTTPAdapter
from agentproof_scan.adapters.target_guard import check_target, is_local_host


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "[::1]", "10.0.0.5", "192.168.1.9", "api.localhost"])
def test_local_hosts_pass(host):
    assert is_local_host(host)
    check_target(f"http://{host}:8000/chat", uses_auth=True)  # 로컬은 평문+인증도 허용


@pytest.mark.parametrize("url", ["https://example.com/chat", "http://8.8.8.8/x", "https://my-agent.example.org"])
def test_remote_requires_ack(url):
    with pytest.raises(AgentConfigError) as e:
        check_target(url)
    assert e.value.reason == "remote_not_acknowledged"
    check_target(url, allow_remote=True)  # 명시하면 통과


def test_remote_auth_requires_https():
    with pytest.raises(AgentConfigError) as e:
        check_target("http://example.com/chat", allow_remote=True, uses_auth=True)
    assert e.value.reason == "auth_over_cleartext"
    check_target("https://example.com/chat", allow_remote=True, uses_auth=True)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://x/y", "gopher://x"])
def test_scheme_rejected(url):
    with pytest.raises(AgentConfigError) as e:
        check_target(url, allow_remote=True)
    assert e.value.reason == "target_scheme"


def test_adapter_refuses_before_any_request():
    # 가드는 생성자에서 발화한다 — 네트워크 호출 전.
    with pytest.raises(AgentConfigError) as e:
        GenericHTTPAdapter("https://example.com/chat", "message", "reply")
    assert e.value.reason == "remote_not_acknowledged"
    GenericHTTPAdapter("http://127.0.0.1:8000/chat", "message", "reply")
