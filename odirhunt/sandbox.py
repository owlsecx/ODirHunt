from __future__ import annotations

from .banner import banner
from .print_helpers import clear, ok, section
from .recon_guards import _host_is_blocked, hunt_secrets, mine_params
from .url_utils import normalize_target, same_origin


def module_sandbox():
    """Offline self-test — no network."""
    clear(); banner()
    section("OFFLINE SANDBOX SELF-TEST")
    n = 0
    # normalize
    assert normalize_target("example.com").startswith("https://")
    ok("normalize_target OK"); n += 1
    # secret hunter
    sample = 'const api_key = "AKIAIOSFODNN7EXAMPLE"; password = "hunter2x"'
    hits = hunt_secrets(sample, "https://lab.local/app.js")
    assert hits
    ok(f"secret hunter: {len(hits)} hit(s)"); n += 1
    # param mine
    pm = mine_params("https://t.local/x?file=1&id=2")
    assert "file" in pm and "id" in pm
    ok(f"param miner: {list(pm)}"); n += 1
    # SSRF guard
    assert _host_is_blocked("127.0.0.1", False) is True
    assert _host_is_blocked("127.0.0.1", True) is False
    assert _host_is_blocked("localhost", False) is True
    assert _host_is_blocked("169.254.169.254", False) is True
    ok("SSRF private-IP guard OK"); n += 1
    # path helpers
    assert same_origin("https://a.com/x", "https://a.com/y")
    ok("same_origin OK"); n += 1
    print()
    ok(f"Sandbox passed ({n}/5). No network used.")
