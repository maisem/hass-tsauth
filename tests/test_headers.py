"""Transport-only Serve trust: forwarded addresses and client claims are not proof."""

from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from multidict import CIMultiDict

from custom_components.tsidp.headers import (
    LOGIN_HEADER,
    SECRET_HEADER,
    SERVE_ISSUER,
    Forwarder,
    HeaderIdentity,
    proxy_address,
    served_origin,
)

LOGIN = "owner@example.test"


def request(peer, headers=None, *, remote="127.0.0.1"):
    return SimpleNamespace(
        transport=Mock(get_extra_info=Mock(return_value=peer)),
        headers=CIMultiDict(headers if headers is not None else {LOGIN_HEADER: LOGIN}),
        remote=remote,
    )


@pytest.mark.parametrize(
    "peer",
    [
        ("127.0.0.1", 45678),
        ("::1", 45678, 0, 0),
        ("::ffff:127.0.0.1", 45678, 0, 0),
    ],
)
def test_exact_loopback_transport_not_rewritten_remote(peer):
    identity = HeaderIdentity(("127.0.0.1", "::1")).read(request(peer, remote="100.101.102.103"))
    assert identity.issuer == SERVE_ISSUER
    assert identity.subject == LOGIN
    assert identity.name is None and identity.email is None


@pytest.mark.parametrize(
    "peer",
    [
        ("192.168.1.45", 45678),
        ("100.101.102.103", 45678),
        ("fd7a:115c:a1e0::123", 45678, 0, 0),
        ("127.0.0.2", 45678),
        ("::ffff:192.168.1.45", 45678),
        ("::1%eth0", 45678),
        ("not-an-ip", 45678),
        ("127.0.0.1",),
        None,
        "/unix/socket",
    ],
)
def test_lan_tailnet_other_loopback_or_unknown_transport_cannot_spoof(peer):
    headers = {
        LOGIN_HEADER: LOGIN,
        "X-Forwarded-For": "127.0.0.1",
        "Forwarded": "for=127.0.0.1",
        "X-Real-IP": "::1",
    }
    assert HeaderIdentity(("127.0.0.1", "::1")).read(request(peer, headers)) is None


def test_missing_transport_fails_closed():
    value = request(("127.0.0.1", 1))
    value.transport = None
    assert HeaderIdentity(("127.0.0.1",)).read(value) is None


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Tailscale-User-Name": LOGIN},
        {LOGIN_HEADER: ""},
        {LOGIN_HEADER: " " + LOGIN},
        {LOGIN_HEADER: LOGIN + " "},
        {LOGIN_HEADER: LOGIN + "\t"},
        {LOGIN_HEADER: LOGIN + "\r\nother"},
        {LOGIN_HEADER: LOGIN + "\x7f"},
        {LOGIN_HEADER: LOGIN + "," + LOGIN},
        {LOGIN_HEADER: "a" * 513},
        [(LOGIN_HEADER, LOGIN), (LOGIN_HEADER, LOGIN)],
        [(LOGIN_HEADER, LOGIN), ("tailscale-user-login", "attacker@example.test")],
    ],
)
def test_absent_invalid_combined_or_duplicate_identity_is_never_accepted(headers):
    assert HeaderIdentity(("127.0.0.1",)).read(request(("127.0.0.1", 1), headers)) is None


def test_specific_verified_proxy_address_not_entire_network():
    policy = HeaderIdentity(("172.30.33.7",))
    assert policy.read(request(("172.30.33.7", 1))).subject == LOGIN
    assert policy.read(request(("172.30.33.8", 1))) is None
    assert policy.read(request(("127.0.0.1", 1))) is None


@pytest.mark.parametrize(
    "value",
    ["localhost", "127.0.0.0/8", "0.0.0.0/0", "*", "::/0", "::1%lo", "", None, 2130706433],
)
def test_only_explicit_address_literals(value):
    with pytest.raises(ValueError):
        proxy_address(value)


def test_empty_trust_list_rejected():
    with pytest.raises(ValueError):
        HeaderIdentity(())


SECRET = "forwarder-test-secret-0123456789abcdef"
BASE = "https://ha.example.test"
FORWARDED = "https://home.example.test"
FORWARDER_PEER = ("100.101.102.103", 45678)


def forwarding():
    return HeaderIdentity(("127.0.0.1",), (Forwarder("100.101.102.103", FORWARDED, SECRET),))


def test_forwarder_with_its_secret_supplies_identity_and_its_own_origin():
    policy = forwarding()
    value = request(FORWARDER_PEER, {LOGIN_HEADER: LOGIN, SECRET_HEADER: SECRET})
    assert policy.read(value).subject == LOGIN
    assert policy.read(value).issuer == SERVE_ISSUER
    assert policy.origin(value, BASE) == FORWARDED
    assert served_origin(SimpleNamespace(origin=BASE, header_identity=policy), value) == FORWARDED


@pytest.mark.parametrize(
    "secret",
    [
        None,
        "",
        SECRET[:-1],
        SECRET + "x",
        SECRET.upper(),
        " " + SECRET,
        SECRET + "," + SECRET,
        "\udcff",
        [SECRET, SECRET],
    ],
)
def test_forwarder_address_without_the_exact_single_secret_proves_nothing(secret):
    headers = [(LOGIN_HEADER, LOGIN)]
    if isinstance(secret, list):
        headers += [(SECRET_HEADER, item) for item in secret]
    elif secret is not None:
        headers.append((SECRET_HEADER, secret))
    policy = forwarding()
    value = request(FORWARDER_PEER, headers)
    assert policy.read(value) is None
    assert policy.forwarder(value) is None
    assert policy.origin(value, BASE) == BASE


@pytest.mark.parametrize(
    "peer",
    [
        ("100.101.102.104", 45678),
        ("192.168.1.45", 45678),
        ("::1", 45678, 0, 0),
        ("fd7a:115c:a1e0::123", 45678, 0, 0),
        None,
    ],
)
def test_secret_from_any_other_peer_proves_nothing(peer):
    policy = forwarding()
    headers = {
        LOGIN_HEADER: LOGIN,
        SECRET_HEADER: SECRET,
        "X-Forwarded-For": "100.101.102.103",
    }
    value = request(peer, headers, remote="100.101.102.103")
    assert policy.read(value) is None
    assert policy.origin(value, BASE) == BASE


def test_trusted_proxy_keeps_base_origin_and_needs_no_secret():
    policy = forwarding()
    for headers in ({LOGIN_HEADER: LOGIN}, {LOGIN_HEADER: LOGIN, SECRET_HEADER: SECRET}):
        value = request(("127.0.0.1", 1), headers)
        assert policy.read(value).subject == LOGIN
        assert policy.origin(value, BASE) == BASE


@pytest.mark.parametrize(
    "headers",
    [
        {SECRET_HEADER: SECRET},
        {SECRET_HEADER: SECRET, LOGIN_HEADER: ""},
        [(SECRET_HEADER, SECRET), (LOGIN_HEADER, LOGIN), (LOGIN_HEADER, LOGIN)],
        {SECRET_HEADER: SECRET, LOGIN_HEADER: LOGIN + ",other@example.test"},
    ],
)
def test_forwarder_without_one_valid_login_is_no_identity(headers):
    assert forwarding().read(request(FORWARDER_PEER, headers)) is None


def test_forwarder_cannot_share_an_address():
    with pytest.raises(ValueError):
        HeaderIdentity(("127.0.0.1",), (Forwarder("127.0.0.1", FORWARDED, SECRET),))
    with pytest.raises(ValueError):
        HeaderIdentity(
            ("127.0.0.1",),
            (
                Forwarder("100.101.102.103", FORWARDED, SECRET),
                Forwarder("::ffff:100.101.102.103", "https://other.example.test", SECRET),
            ),
        )


def test_secret_never_in_repr():
    assert SECRET not in repr(Forwarder("100.101.102.103", FORWARDED, SECRET))
