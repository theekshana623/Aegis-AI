"""Manifest / lockfile / SBOM parsing (offline, deterministic)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from aegis.cve import manifests


def test_requirements():
    comps = manifests.parse("urllib3==1.26.4\nflask==2.0.0  # pin\n-r other.txt\n", "requirements.txt")
    got = {(c.name, c.version) for c in comps}
    assert ("urllib3", "1.26.4") in got and ("flask", "2.0.0") in got


def test_package_lock_v3():
    text = '{"packages":{"":{"name":"app"},"node_modules/lodash":{"version":"4.17.4"}}}'
    comps = manifests.parse(text, "package-lock.json")
    assert any(c.ecosystem == "npm" and c.name == "lodash" and c.version == "4.17.4" for c in comps)


def test_cargo_lock():
    text = '[[package]]\nname = "regex"\nversion = "1.3.0"\n'
    comps = manifests.parse(text, "Cargo.lock")
    assert any(c.ecosystem == "crates.io" and c.name == "regex" and c.version == "1.3.0" for c in comps)


def test_go_mod():
    text = "module x\nrequire github.com/gin-gonic/gin v1.6.0\n"
    comps = manifests.parse(text, "go.mod")
    assert any(c.ecosystem == "Go" and "gin" in c.name and c.version == "1.6.0" for c in comps)


def test_gemfile_lock():
    text = "GEM\n  specs:\n    rails (5.2.0)\n    nokogiri (1.8.1)\n"
    comps = manifests.parse(text, "Gemfile.lock")
    got = {(c.name, c.version) for c in comps}
    assert ("rails", "5.2.0") in got and ("nokogiri", "1.8.1") in got


def test_composer_lock():
    text = '{"packages":[{"name":"monolog/monolog","version":"1.0.0"}]}'
    comps = manifests.parse(text, "composer.lock")
    assert any(c.ecosystem == "Packagist" and c.name == "monolog/monolog" for c in comps)


def test_pom_xml():
    text = ("<project><dependencies><dependency><groupId>org.apache.commons</groupId>"
            "<artifactId>commons-text</artifactId><version>1.9</version></dependency>"
            "</dependencies></project>")
    comps = manifests.parse(text, "pom.xml")
    assert any(c.ecosystem == "Maven" and c.name == "org.apache.commons:commons-text" for c in comps)


def test_cyclonedx_sbom():
    text = '{"bomFormat":"CycloneDX","components":[{"purl":"pkg:pypi/django@3.2.0"}]}'
    comps = manifests.parse(text, "sbom.json")
    assert any(c.ecosystem == "PyPI" and c.name == "django" and c.version == "3.2.0" for c in comps)


def test_spdx_sbom():
    text = ('{"spdxVersion":"SPDX-2.3","packages":[{"name":"x","externalRefs":'
            '[{"referenceLocator":"pkg:npm/express@4.17.1"}]}]}')
    comps = manifests.parse(text, "spdx.json")
    assert any(c.ecosystem == "npm" and c.name == "express" and c.version == "4.17.1" for c in comps)


if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("OK")
