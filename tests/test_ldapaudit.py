from ldapaudit import _ldap as L
from ldapaudit import cli


def row(**kw):
    r = {"host": "10.0.0.10", "dc": "dc01.corp.local", "domain": "corp.local", "domain_level": "2016", "forest_level": "2016",
         "anonymous_search": False, "signing": "required", "simple_bind": "blocked", "ldaps": "TLSv1.3",
         "channel_binding": "required", "evidence": {}, "credentialed": True}
    r.update(kw)
    return r


def checks(r):
    return {f.check: f.severity for f in cli.findings_for(r)}


def test_hardened_dc():
    assert checks(row()) == {}


def test_weak_dc():
    r = row(anonymous_search=True, signing="not required", simple_bind="allowed", channel_binding="not required",
            domain_level="2008 R2", forest_level="2003", dsheuristics="0000002", evidence={"anonymous_sample": ["alice"]})
    assert checks(r) == {"ldap-anonymous-search": "high", "ldap-dsheuristics-anonymous": "medium", "ldap-signing-not-required": "high",
                         "ldap-cleartext-simple-bind": "medium", "ldaps-channel-binding-not-required": "medium",
                         "ad-domain-level-old": "low", "ad-forest-level-old": "low"}


def test_no_ldaps():
    assert checks(row(ldaps="no", channel_binding="")) == {"ldaps-unavailable": "low"}
    assert checks(row(ldaps="TLSv1")) == {"ldaps-old-tls": "low"}


def test_inferred_wording():
    f = cli.findings_for(row(signing="not required", credentialed=False))
    assert "inferred" in f[0].detail


class FakeLDAP:
    """Answers binds like a DC with a given policy."""
    require_signing = True

    def __init__(self, *a, **k):
        pass

    def bind_simple(self, name, pw):
        if self.require_signing:
            raise L.LDAPError(8, "00002028: The server requires binds to turn on integrity checking", "simple bind")
        raise L.LDAPError(49, "80090308: LdapErr: data 52e", "simple bind")

    def bind_ntlm(self, *a, **k):
        if self.require_signing and not k.get("seal"):
            raise L.LDAPError(8, "strongerAuthRequired", "NTLM bind")

    def close(self):
        pass


def test_simple_bind_inference(monkeypatch):
    monkeypatch.setattr(cli.L, "LDAP", FakeLDAP)
    FakeLDAP.require_signing = True
    assert cli.check_simple("h", L.Creds(), 1)[0] == "blocked"
    FakeLDAP.require_signing = False
    assert cli.check_simple("h", L.Creds(), 1)[0] == "allowed"


def test_signing_with_credentials(monkeypatch):
    monkeypatch.setattr(cli.L, "LDAP", FakeLDAP)
    FakeLDAP.require_signing = True
    assert cli.check_signing("h", L.Creds("alice", "pw", "CORP"), 1)[0] == "required"
    FakeLDAP.require_signing = False
    assert cli.check_signing("h", L.Creds("alice", "pw", "CORP"), 1)[0] == "not required"
