"""Offline unit tests: scope semantics, extraction and classification.

No network access is required, so these run in CI.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from reconx.jsext import extract_endpoints, extract_secrets, extract_sourcemaps
from reconx.scope import Scope
from reconx.urls import classify, links_from_body


@pytest.fixture()
def scope(tmp_path: Path) -> Scope:
    path = tmp_path / "scope.txt"
    path.write_text(
        "\n".join(
            [
                "# engagement scope",
                "example.com",
                "*.api.example.net",
                "!dev.example.com",
                "10.0.0.0/24",
            ]
        )
    )
    return Scope.from_files([path])


def test_apex_rule_covers_host_and_subdomains(scope: Scope) -> None:
    assert scope.in_scope("example.com")
    assert scope.in_scope("www.example.com")
    assert scope.in_scope("deep.nested.example.com")


def test_exclusion_always_wins(scope: Scope) -> None:
    assert not scope.in_scope("dev.example.com")
    assert not scope.in_scope("x.dev.example.com")


def test_wildcard_does_not_cover_the_apex(scope: Scope) -> None:
    assert scope.in_scope("a.api.example.net")
    assert not scope.in_scope("example.net")


def test_cidr_rules(scope: Scope) -> None:
    assert scope.in_scope("10.0.0.7")
    assert not scope.in_scope("10.0.1.7")


def test_out_of_scope_is_rejected(scope: Scope) -> None:
    assert not scope.in_scope("unrelated.org")


def test_wildcard_roots_stay_minimal(scope: Scope) -> None:
    # *.api.example.net is its own root; it must not expand to example.net
    assert set(scope.apexes) == {"example.com", "api.example.net"}
    assert "example.net" not in scope.apexes


def test_csv_export_skips_ineligible_rows(tmp_path: Path) -> None:
    csv_path = tmp_path / "scope.csv"
    csv_path.write_text(
        "identifier,asset_type,eligible_for_submission\n"
        "example.com,DOMAIN,true\n"
        "legacy.example.com,URL,false\n"
        "*.example.com,WILDCARD,true\n"
    )
    scope = Scope.from_files([csv_path])
    assert len(scope.includes) == 2
    assert any("legacy" in s for s in scope.skipped)


def test_secret_detection() -> None:
    # Built from fragments so GitHub push protection does not flag the fixture
    # file itself as containing a live Stripe/AWS credential.
    aws_sample = "AKIA" + "IOSFODNN7EXAMPLE"
    stripe_sample = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx"
    jwt_sample = (
        "eyJhbGciOiJIUzI1NiJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
        ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )
    sample = (
        f'var a = "{aws_sample}";'
        f' var b = "{stripe_sample}";'
        f" const jwt = '{jwt_sample}';"
    )
    kinds = {hit.kind for hit in extract_secrets(sample, "https://example.com/app.js")}
    assert "AWS access key" in kinds
    assert "Stripe secret key" in kinds
    assert "JWT" in kinds


def test_endpoint_extraction() -> None:
    sample = 'fetch("/api/v1/users/7"); const g = "https://internal.example.com/graphql";'
    endpoints, hosts = extract_endpoints(sample)
    assert "/api/v1/users/7" in endpoints
    assert "https://internal.example.com/graphql" in endpoints
    assert hosts == {"internal.example.com"}


def test_sourcemap_extraction() -> None:
    sample = "console.log(1)\n//# sourceMappingURL=main.js.map\n"
    assert extract_sourcemaps(sample, "https://example.com/static/app.js") == [
        "https://example.com/static/main.js.map"
    ]


def test_url_classification() -> None:
    urls = [
        "https://example.com/api/v1/orders/42?tenant=9",
        "https://example.com/login?next=/admin",
        "https://example.com/static/app.js",
        "https://example.com/backup.zip",
    ]
    data = classify(urls)
    buckets = data["buckets"]
    assert "https://example.com/api/v1/orders/42?tenant=9" in buckets["api"]
    assert "https://example.com/login?next=/admin" in buckets["auth"]
    assert any("backup.zip" in u for u in buckets["backup"])
    assert ("tenant", 1) in data["interesting_params"]


def test_link_extraction_ignores_pseudo_schemes() -> None:
    html = (
        '<a href="/dashboard">d</a>'
        '<a href="javascript:void(0)">x</a>'
        '<a href="mailto:a@b.c">m</a>'
        '<form action="https://example.com/api/login"></form>'
    )
    links = links_from_body(html, "https://example.com/app")
    assert "https://example.com/dashboard" in links
    assert "https://example.com/api/login" in links
    assert not any(link.startswith(("javascript:", "mailto:")) for link in links)


def test_elapsed_prefix_is_cumulative(capsys) -> None:
    """Stage banners used to reset the clock, so the final summary reported
    only the last stage's duration instead of the whole run."""
    from reconx.util import Log

    log = Log("info", color=False)
    start = log.t0
    log.stage("first")
    assert log.t0 == start
    log.stage("second")
    assert log.t0 == start
