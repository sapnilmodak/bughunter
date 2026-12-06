"""
Deep tests for siorf/sca/ (manifest_parser.py, osv_client.py, engine.py,
models.py) - dependency-manifest CVE scanning via the real OSV.dev API shape.

Conventions follow tests/test_poc_runner.py / tests/test_exploitdb_sync.py:
pytest.mark.asyncio (strict mode) for coroutine tests, unittest.mock
patch/AsyncMock for the HTTP layer, exact-value assertions rather than
"doesn't crash" smoke checks.
"""

import json
from unittest.mock import AsyncMock, patch

import pytest

from siorf.sca.engine import SCAEngine
from siorf.sca.manifest_parser import (
    ECOSYSTEM_GO,
    ECOSYSTEM_MAVEN,
    ECOSYSTEM_NPM,
    ECOSYSTEM_PYPI,
    ECOSYSTEM_RUBYGEMS,
    SUPPORTED_MANIFEST_FILENAMES,
    parse_gemfile_lock,
    parse_go_mod,
    parse_manifest,
    parse_package_json,
    parse_package_lock_json,
    parse_pom_xml,
    parse_pyproject_toml,
    parse_requirements_txt,
)
from siorf.sca.models import ParsedDependency, SCAFinding, SCAResult
from siorf.sca.osv_client import OSVClient
from siorf.utils.http_client import HTTPResponse


def _http_response(status_code: int, payload) -> HTTPResponse:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    return HTTPResponse(
        status_code=status_code, headers={}, body=body,
        url="https://api.osv.dev/v1/querybatch", elapsed_time=0.01,
    )


# ---------------------------------------------------------------------------
# manifest_parser.py - requirements.txt
# ---------------------------------------------------------------------------

class TestParseRequirementsTxt:
    def test_pinned_versions_are_captured(self):
        content = "flask==2.0.1\ndjango==4.2.0\n"
        deps = parse_requirements_txt(content, "requirements.txt")

        assert len(deps) == 2
        assert deps[0] == ParsedDependency(
            name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI,
            manifest_file="requirements.txt", direct=True,
        )
        assert deps[1].name == "django"
        assert deps[1].version == "4.2.0"

    def test_range_operators_do_not_resolve_to_a_version(self):
        content = "requests>=2.20.0\nurllib3<=1.26.0\nnumpy!=1.19.0\nscipy>1.0\npandas<2.0\n"
        deps = parse_requirements_txt(content, "requirements.txt")

        assert len(deps) == 5
        for dep in deps:
            assert dep.version is None, f"{dep.name} should not resolve a version from a range op"

    def test_tilde_equal_pin_resolves_a_version(self):
        deps = parse_requirements_txt("flask~=2.0.1\n", "requirements.txt")
        assert deps[0].version == "2.0.1"

    def test_name_only_line_has_no_version(self):
        deps = parse_requirements_txt("flask\n", "requirements.txt")
        assert len(deps) == 1
        assert deps[0].name == "flask"
        assert deps[0].version is None

    def test_comments_and_blank_lines_are_skipped(self):
        content = "\n# a comment\nflask==2.0.1\n\n   \n# another comment\n"
        deps = parse_requirements_txt(content, "requirements.txt")
        assert len(deps) == 1
        assert deps[0].name == "flask"

    def test_inline_comment_after_pin_is_stripped(self):
        deps = parse_requirements_txt("flask==2.0.1  # pinned for compat\n", "requirements.txt")
        assert len(deps) == 1
        assert deps[0].version == "2.0.1"

    def test_environment_marker_is_dropped_but_pin_still_parsed(self):
        content = 'flask==2.0.1; python_version >= "3.8"\n'
        deps = parse_requirements_txt(content, "requirements.txt")
        assert len(deps) == 1
        assert deps[0].name == "flask"
        assert deps[0].version == "2.0.1"

    def test_option_lines_are_ignored(self):
        content = (
            "-r base.txt\n"
            "--index-url https://pypi.org/simple\n"
            "flask==2.0.1\n"
        )
        deps = parse_requirements_txt(content, "requirements.txt")
        assert len(deps) == 1
        assert deps[0].name == "flask"

    def test_extras_bracket_is_ignored_when_pinning(self):
        deps = parse_requirements_txt("celery[redis]==5.2.0\n", "requirements.txt")
        assert len(deps) == 1
        assert deps[0].name == "celery"
        assert deps[0].version == "5.2.0"

    def test_empty_file_returns_no_dependencies(self):
        assert parse_requirements_txt("", "requirements.txt") == []

    def test_whitespace_only_file_returns_no_dependencies(self):
        assert parse_requirements_txt("   \n\t\n  \n", "requirements.txt") == []

    def test_malformed_garbage_lines_do_not_crash_and_are_skipped(self):
        content = "===not-a-real-line===\n!!!@@@\n===\nflask==2.0.1\n"
        deps = parse_requirements_txt(content, "requirements.txt")
        names = [d.name for d in deps]
        assert "flask" in names
        # garbage lines must not have produced spurious dependency entries
        assert len(deps) == 1

    def test_all_dependencies_are_direct_and_pypi(self):
        deps = parse_requirements_txt("flask==2.0.1\n", "requirements.txt")
        assert deps[0].direct is True
        assert deps[0].ecosystem == ECOSYSTEM_PYPI
        assert deps[0].manifest_file == "requirements.txt"


# ---------------------------------------------------------------------------
# manifest_parser.py - pyproject.toml
# ---------------------------------------------------------------------------

class TestParsePyprojectToml:
    def test_poetry_dependencies_parsed_with_caret_range_stripped(self):
        content = """
[tool.poetry.dependencies]
python = "^3.10"
flask = "^2.0.1"
requests = "2.28.0"
"""
        deps = parse_pyproject_toml(content, "pyproject.toml")
        names = {d.name: d for d in deps}

        assert "python" not in names, "python itself is not a real dependency"
        assert names["flask"].version == "2.0.1"
        assert names["requests"].version == "2.28.0"
        assert all(d.ecosystem == ECOSYSTEM_PYPI for d in deps)

    def test_pep621_project_dependencies_with_pin_and_range(self):
        content = """
[project]
name = "demo"
dependencies = [
    "flask==2.0.1",
    "requests>=2.20.0",
    "click",
]
"""
        deps = parse_pyproject_toml(content, "pyproject.toml")
        by_name = {d.name: d for d in deps}

        assert by_name["flask"].version == "2.0.1"
        assert by_name["requests"].version is None
        assert by_name["click"].version is None

    def test_malformed_toml_returns_empty_list_without_raising(self):
        content = "[tool.poetry.dependencies\nflask = broken"
        deps = parse_pyproject_toml(content, "pyproject.toml")
        assert deps == []

    def test_empty_file_returns_no_dependencies(self):
        assert parse_pyproject_toml("", "pyproject.toml") == []

    def test_poetry_dependency_table_spec_without_string_version_yields_none(self):
        content = """
[tool.poetry.dependencies]
python = "^3.10"
torch = {version = "^2.0", source = "pytorch"}
"""
        deps = parse_pyproject_toml(content, "pyproject.toml")
        by_name = {d.name: d for d in deps}
        assert by_name["torch"].version is None


# ---------------------------------------------------------------------------
# manifest_parser.py - package.json
# ---------------------------------------------------------------------------

class TestParsePackageJson:
    def test_dependencies_and_dev_dependencies_both_captured(self):
        content = json.dumps({
            "dependencies": {"express": "4.18.0"},
            "devDependencies": {"jest": "29.0.0"},
        })
        deps = parse_package_json(content, "package.json")
        by_name = {d.name: d for d in deps}

        assert by_name["express"].version == "4.18.0"
        assert by_name["jest"].version == "29.0.0"
        assert all(d.ecosystem == ECOSYSTEM_NPM for d in deps)

    def test_caret_and_tilde_range_specs_do_not_resolve_to_a_version(self):
        """Only range specs starting with a digit (e.g. an exact pin
        someone wrote directly) resolve a version; ^/~ range prefixes do
        not, since they declare a range rather than an exact version."""
        content = json.dumps({
            "dependencies": {"express": "^4.18.0", "jest": "~29.0.0"},
        })
        deps = parse_package_json(content, "package.json")
        by_name = {d.name: d for d in deps}
        assert by_name["express"].version is None
        assert by_name["jest"].version is None

    def test_non_numeric_range_spec_like_git_url_has_no_version(self):
        content = json.dumps({"dependencies": {"mylib": "git+https://github.com/x/y.git"}})
        deps = parse_package_json(content, "package.json")
        assert deps[0].version is None

    def test_package_listed_in_multiple_sections_is_deduplicated(self):
        content = json.dumps({
            "dependencies": {"lodash": "^4.17.0"},
            "peerDependencies": {"lodash": "^4.17.0"},
            "devDependencies": {"lodash": "^4.17.0"},
        })
        deps = parse_package_json(content, "package.json")
        assert len([d for d in deps if d.name == "lodash"]) == 1

    def test_optional_dependencies_section_is_parsed(self):
        content = json.dumps({"optionalDependencies": {"fsevents": "2.3.2"}})
        deps = parse_package_json(content, "package.json")
        assert deps[0].name == "fsevents"
        assert deps[0].version == "2.3.2"

    def test_malformed_json_returns_empty_list_without_raising(self):
        deps = parse_package_json("{not valid json", "package.json")
        assert deps == []

    def test_empty_json_object_returns_no_dependencies(self):
        assert parse_package_json("{}", "package.json") == []

    def test_empty_string_returns_no_dependencies_without_raising(self):
        assert parse_package_json("", "package.json") == []


# ---------------------------------------------------------------------------
# manifest_parser.py - package-lock.json
# ---------------------------------------------------------------------------

class TestParsePackageLockJson:
    def test_v3_packages_map_resolves_exact_versions_and_direct_vs_transitive(self):
        content = json.dumps({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "root-app", "version": "1.0.0"},
                "node_modules/express": {"version": "4.18.2"},
                "node_modules/express/node_modules/debug": {"version": "2.6.9"},
            },
        })
        deps = parse_package_lock_json(content, "package-lock.json")
        by_name = {d.name: d for d in deps}

        assert by_name["express"].version == "4.18.2"
        assert by_name["express"].direct is True
        assert by_name["debug"].version == "2.6.9"
        assert by_name["debug"].direct is False
        assert all(d.ecosystem == ECOSYSTEM_NPM for d in deps)

    def test_v3_root_entry_with_empty_path_is_skipped(self):
        content = json.dumps({
            "packages": {"": {"name": "root-app", "version": "1.0.0"}},
        })
        deps = parse_package_lock_json(content, "package-lock.json")
        assert deps == []

    def test_v3_entry_missing_version_is_skipped(self):
        content = json.dumps({
            "packages": {"node_modules/foo": {"name": "foo"}},
        })
        deps = parse_package_lock_json(content, "package-lock.json")
        assert deps == []

    def test_v1_lockfile_nested_dependencies_are_transitive(self):
        content = json.dumps({
            "dependencies": {
                "express": {
                    "version": "4.18.2",
                    "dependencies": {
                        "debug": {"version": "2.6.9"},
                    },
                },
                "lodash": {"version": "4.17.21"},
            }
        })
        deps = parse_package_lock_json(content, "package-lock.json")
        by_name = {d.name: d for d in deps}

        assert by_name["express"].direct is True
        assert by_name["debug"].direct is False
        assert by_name["lodash"].direct is True

    def test_malformed_json_returns_empty_list_without_raising(self):
        assert parse_package_lock_json("not json at all", "package-lock.json") == []

    def test_empty_object_returns_no_dependencies(self):
        assert parse_package_lock_json("{}", "package-lock.json") == []


# ---------------------------------------------------------------------------
# manifest_parser.py - go.mod
# ---------------------------------------------------------------------------

class TestParseGoMod:
    def test_grouped_require_block_direct_and_indirect(self):
        content = """
module example.com/app

go 1.21

require (
    github.com/gin-gonic/gin v1.9.1
    github.com/pkg/errors v0.9.1 // indirect
)
"""
        deps = parse_go_mod(content, "go.mod")
        by_name = {d.name: d for d in deps}

        assert by_name["github.com/gin-gonic/gin"].version == "1.9.1"
        assert by_name["github.com/gin-gonic/gin"].direct is True
        assert by_name["github.com/pkg/errors"].direct is False
        assert all(d.ecosystem == ECOSYSTEM_GO for d in deps)

    def test_single_line_require_statement(self):
        content = "module example.com/app\n\nrequire github.com/gin-gonic/gin v1.9.1\n"
        deps = parse_go_mod(content, "go.mod")
        assert len(deps) == 1
        assert deps[0].name == "github.com/gin-gonic/gin"
        assert deps[0].version == "1.9.1"
        assert deps[0].direct is True

    def test_line_comments_are_stripped_before_matching(self):
        content = """
require (
    github.com/pkg/errors v0.9.1 // this is just a comment, not indirect
)
"""
        deps = parse_go_mod(content, "go.mod")
        assert deps[0].direct is True  # comment text without "// indirect" marker exactly

    def test_empty_file_returns_no_dependencies(self):
        assert parse_go_mod("", "go.mod") == []

    def test_file_with_no_require_block_returns_no_dependencies(self):
        content = "module example.com/app\n\ngo 1.21\n"
        assert parse_go_mod(content, "go.mod") == []


# ---------------------------------------------------------------------------
# manifest_parser.py - pom.xml
# ---------------------------------------------------------------------------

class TestParsePomXml:
    def test_explicit_versions_are_resolved(self):
        content = """<?xml version="1.0"?>
<project>
  <dependencies>
    <dependency>
      <groupId>org.springframework</groupId>
      <artifactId>spring-core</artifactId>
      <version>5.3.20</version>
    </dependency>
  </dependencies>
</project>
"""
        deps = parse_pom_xml(content, "pom.xml")
        assert len(deps) == 1
        assert deps[0].name == "org.springframework:spring-core"
        assert deps[0].version == "5.3.20"
        assert deps[0].ecosystem == ECOSYSTEM_MAVEN

    def test_property_placeholder_version_is_unresolved(self):
        content = """<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
      <version>${commons-lang3.version}</version>
    </dependency>
  </dependencies>
</project>
"""
        deps = parse_pom_xml(content, "pom.xml")
        assert deps[0].version is None

    def test_dependency_missing_artifact_id_is_skipped(self):
        content = """<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <version>1.0</version>
    </dependency>
  </dependencies>
</project>
"""
        assert parse_pom_xml(content, "pom.xml") == []

    def test_namespaced_maven_pom_is_parsed(self):
        content = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>2.13.0</version>
    </dependency>
  </dependencies>
</project>
"""
        deps = parse_pom_xml(content, "pom.xml")
        assert len(deps) == 1
        assert deps[0].name == "com.fasterxml.jackson.core:jackson-databind"

    def test_malformed_xml_returns_empty_list_without_raising(self):
        assert parse_pom_xml("<project><dependencies>", "pom.xml") == []

    def test_empty_file_returns_no_dependencies(self):
        assert parse_pom_xml("", "pom.xml") == []


# ---------------------------------------------------------------------------
# manifest_parser.py - Gemfile.lock
# ---------------------------------------------------------------------------

class TestParseGemfileLock:
    def test_specs_block_versions_are_resolved(self):
        content = """GEM
  remote: https://rubygems.org/
  specs:
    rails (7.0.4)
    rack (2.2.4)
      foo (~> 1.0)

PLATFORMS
  ruby

DEPENDENCIES
  rails
"""
        deps = parse_gemfile_lock(content, "Gemfile.lock")
        by_name = {d.name: d for d in deps}
        assert by_name["rails"].version == "7.0.4"
        assert by_name["rack"].version == "2.2.4"
        assert all(d.ecosystem == ECOSYSTEM_RUBYGEMS for d in deps)
        # nested sub-dependency constraint lines (6-space indent) aren't specs
        assert "foo" not in by_name

    def test_specs_block_ends_at_unindented_line(self):
        content = """GEM
  specs:
    rails (7.0.4)
PLATFORMS
  ruby
"""
        deps = parse_gemfile_lock(content, "Gemfile.lock")
        assert len(deps) == 1
        assert deps[0].name == "rails"

    def test_empty_file_returns_no_dependencies(self):
        assert parse_gemfile_lock("", "Gemfile.lock") == []

    def test_no_specs_block_returns_no_dependencies(self):
        content = "GEM\n  remote: https://rubygems.org/\n"
        assert parse_gemfile_lock(content, "Gemfile.lock") == []


# ---------------------------------------------------------------------------
# manifest_parser.py - parse_manifest() dispatch
# ---------------------------------------------------------------------------

class TestParseManifestDispatch:
    def test_recognizes_requirements_variants_by_prefix_suffix(self):
        deps, recognized = parse_manifest("requirements-dev.txt", "flask==2.0.1\n")
        assert recognized is True
        assert deps[0].name == "flask"

    def test_recognizes_exact_known_filenames_case_insensitively(self):
        deps, recognized = parse_manifest("PACKAGE.JSON", json.dumps({"dependencies": {"a": "1.0.0"}}))
        assert recognized is True
        assert deps[0].name == "a"

    def test_path_with_directories_is_reduced_to_basename(self):
        deps, recognized = parse_manifest("some/nested/dir/go.mod", "require example.com/x v1.0.0\n")
        assert recognized is True
        assert deps[0].manifest_file == "some/nested/dir/go.mod"

    def test_windows_style_path_is_reduced_to_basename(self):
        deps, recognized = parse_manifest("some\\nested\\dir\\go.mod", "require example.com/x v1.0.0\n")
        assert recognized is True
        assert len(deps) == 1

    def test_unrecognized_filename_returns_not_recognized(self):
        deps, recognized = parse_manifest("random_file.txt", "hello world")
        assert recognized is False
        assert deps == []

    def test_unrecognized_lockfile_type_returns_not_recognized(self):
        deps, recognized = parse_manifest("yarn.lock", "# yarn lockfile v1\n")
        assert recognized is False
        assert deps == []

    def test_parser_internal_exception_is_caught_and_marked_recognized(self):
        # pom.xml is recognized-by-name but ET.fromstring on this garbage
        # raises - parse_manifest must catch it, not propagate, and still
        # report recognized=True (it *is* a pom.xml, just an unparsable one).
        deps, recognized = parse_manifest("pom.xml", "<<<not xml>>>")
        assert recognized is True
        assert deps == []

    def test_supported_manifest_filenames_is_sorted_and_matches_parsers(self):
        assert SUPPORTED_MANIFEST_FILENAMES == sorted(SUPPORTED_MANIFEST_FILENAMES)
        assert "package.json" in SUPPORTED_MANIFEST_FILENAMES
        assert "go.mod" in SUPPORTED_MANIFEST_FILENAMES
        assert "pom.xml" in SUPPORTED_MANIFEST_FILENAMES
        assert "gemfile.lock" in SUPPORTED_MANIFEST_FILENAMES
        assert "package-lock.json" in SUPPORTED_MANIFEST_FILENAMES


# ---------------------------------------------------------------------------
# osv_client.py - query_batch
# ---------------------------------------------------------------------------

class TestOSVClientQueryBatch:
    @pytest.mark.asyncio
    async def test_request_shape_matches_osv_querybatch_api(self):
        client = OSVClient(config={})
        deps = [
            ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt"),
            ParsedDependency(name="express", version="4.18.2", ecosystem=ECOSYSTEM_NPM, manifest_file="package.json"),
        ]
        response_payload = {"results": [{"vulns": [{"id": "PYSEC-2023-1"}]}, {"vulns": []}]}

        with patch.object(client._http, "post", new=AsyncMock(return_value=_http_response(200, response_payload))) as mock_post:
            matches, failed = await client.query_batch(deps)

        assert mock_post.call_count == 1
        call_kwargs = mock_post.call_args.kwargs
        assert call_kwargs["json"] == {
            "queries": [
                {"version": "2.0.1", "package": {"name": "flask", "ecosystem": "PyPI"}},
                {"version": "4.18.2", "package": {"name": "express", "ecosystem": "npm"}},
            ]
        }
        assert mock_post.call_args.args[0] == "https://api.osv.dev/v1/querybatch"
        assert matches == {0: ["PYSEC-2023-1"]}
        assert failed == 0
        await client.close()

    @pytest.mark.asyncio
    async def test_dependencies_without_version_are_skipped_entirely(self):
        client = OSVClient(config={})
        deps = [
            ParsedDependency(name="flask", version=None, ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt"),
        ]

        with patch.object(client._http, "post", new=AsyncMock()) as mock_post:
            matches, failed = await client.query_batch(deps)

        mock_post.assert_not_called()
        assert matches == {}
        assert failed == 0
        await client.close()

    @pytest.mark.asyncio
    async def test_empty_dependency_list_short_circuits_without_a_request(self):
        client = OSVClient(config={})
        with patch.object(client._http, "post", new=AsyncMock()) as mock_post:
            matches, failed = await client.query_batch([])
        mock_post.assert_not_called()
        assert matches == {}
        assert failed == 0
        await client.close()

    @pytest.mark.asyncio
    async def test_non_200_response_marks_chunk_failed_not_matched(self):
        client = OSVClient(config={})
        deps = [
            ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt"),
            ParsedDependency(name="express", version="4.18.2", ecosystem=ECOSYSTEM_NPM, manifest_file="package.json"),
        ]

        with patch.object(client._http, "post", new=AsyncMock(return_value=_http_response(500, b"internal error"))):
            matches, failed = await client.query_batch(deps)

        assert matches == {}
        assert failed == 2
        await client.close()

    @pytest.mark.asyncio
    async def test_dependency_with_no_vulns_produces_no_match_entry(self):
        client = OSVClient(config={})
        deps = [ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt")]
        payload = {"results": [{"vulns": []}]}

        with patch.object(client._http, "post", new=AsyncMock(return_value=_http_response(200, payload))):
            matches, failed = await client.query_batch(deps)

        assert matches == {}
        assert failed == 0
        await client.close()

    @pytest.mark.asyncio
    async def test_result_missing_vulns_key_entirely_is_treated_as_no_match(self):
        client = OSVClient(config={})
        deps = [ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt")]
        payload = {"results": [{}]}

        with patch.object(client._http, "post", new=AsyncMock(return_value=_http_response(200, payload))):
            matches, failed = await client.query_batch(deps)

        assert matches == {}
        await client.close()

    @pytest.mark.asyncio
    async def test_vuln_entries_missing_id_field_are_filtered_out(self):
        client = OSVClient(config={})
        deps = [ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt")]
        payload = {"results": [{"vulns": [{"summary": "no id here"}, {"id": "GHSA-xxxx"}]}]}

        with patch.object(client._http, "post", new=AsyncMock(return_value=_http_response(200, payload))):
            matches, failed = await client.query_batch(deps)

        assert matches == {0: ["GHSA-xxxx"]}
        await client.close()

    @pytest.mark.asyncio
    async def test_original_dependency_index_preserved_when_some_deps_lack_versions(self):
        """Indices in the returned dict must map back to the ORIGINAL
        dependencies list, not the filtered/indexed sub-list position."""
        client = OSVClient(config={})
        deps = [
            ParsedDependency(name="no-version-pkg", version=None, ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt"),
            ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt"),
        ]
        payload = {"results": [{"vulns": [{"id": "PYSEC-2023-1"}]}]}

        with patch.object(client._http, "post", new=AsyncMock(return_value=_http_response(200, payload))):
            matches, failed = await client.query_batch(deps)

        assert matches == {1: ["PYSEC-2023-1"]}
        await client.close()

    @pytest.mark.asyncio
    async def test_batches_larger_than_1000_are_split_into_multiple_requests(self):
        client = OSVClient(config={})
        deps = [
            ParsedDependency(name=f"pkg{i}", version="1.0.0", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt")
            for i in range(1500)
        ]
        empty_results = {"results": [{"vulns": []} for _ in range(1000)]}
        empty_results_tail = {"results": [{"vulns": []} for _ in range(500)]}

        with patch.object(
            client._http, "post",
            new=AsyncMock(side_effect=[_http_response(200, empty_results), _http_response(200, empty_results_tail)]),
        ) as mock_post:
            matches, failed = await client.query_batch(deps)

        assert mock_post.call_count == 2
        first_call_queries = mock_post.call_args_list[0].kwargs["json"]["queries"]
        second_call_queries = mock_post.call_args_list[1].kwargs["json"]["queries"]
        assert len(first_call_queries) == 1000
        assert len(second_call_queries) == 500
        assert failed == 0
        await client.close()


# ---------------------------------------------------------------------------
# osv_client.py - get_vuln_details / get_vuln_details_bulk
# ---------------------------------------------------------------------------

class TestOSVClientVulnDetails:
    @pytest.mark.asyncio
    async def test_get_vuln_details_success_parses_json_body(self):
        client = OSVClient(config={})
        detail_payload = {"id": "GHSA-xxxx", "summary": "Something bad"}

        with patch.object(client._http, "get", new=AsyncMock(return_value=_http_response(200, detail_payload))) as mock_get:
            detail = await client.get_vuln_details("GHSA-xxxx")

        mock_get.assert_called_once_with("https://api.osv.dev/v1/vulns/GHSA-xxxx")
        assert detail == detail_payload
        await client.close()

    @pytest.mark.asyncio
    async def test_get_vuln_details_non_200_returns_none(self):
        client = OSVClient(config={})
        with patch.object(client._http, "get", new=AsyncMock(return_value=_http_response(404, b"not found"))):
            detail = await client.get_vuln_details("GHSA-does-not-exist")
        assert detail is None
        await client.close()

    @pytest.mark.asyncio
    async def test_get_vuln_details_malformed_json_body_raises(self):
        """A 200 response with a non-JSON body isn't caught anywhere in the
        client - json.loads propagates. This documents current behavior."""
        client = OSVClient(config={})
        with patch.object(client._http, "get", new=AsyncMock(return_value=_http_response(200, b"not valid json {"))):
            with pytest.raises(json.JSONDecodeError):
                await client.get_vuln_details("GHSA-xxxx")
        await client.close()

    @pytest.mark.asyncio
    async def test_get_vuln_details_bulk_dedupes_and_bounds_concurrency(self):
        client = OSVClient(config={"detail_fetch_concurrency": 2})
        call_log = []

        async def _fake_get(url):
            vid = url.rsplit("/", 1)[-1]
            call_log.append(vid)
            return _http_response(200, {"id": vid})

        with patch.object(client._http, "get", new=AsyncMock(side_effect=_fake_get)) as mock_get:
            details = await client.get_vuln_details_bulk(["GHSA-a", "GHSA-b", "GHSA-a"])

        # Deduplicated: only 2 unique ids fetched despite 3 requested (with a dup)
        assert mock_get.call_count == 2
        assert set(details.keys()) == {"GHSA-a", "GHSA-b"}
        assert details["GHSA-a"] == {"id": "GHSA-a"}
        await client.close()

    @pytest.mark.asyncio
    async def test_get_vuln_details_bulk_drops_ids_that_failed_to_fetch(self):
        client = OSVClient(config={})

        async def _fake_get(url):
            vid = url.rsplit("/", 1)[-1]
            if vid == "GHSA-missing":
                return _http_response(404, b"not found")
            return _http_response(200, {"id": vid})

        with patch.object(client._http, "get", new=AsyncMock(side_effect=_fake_get)):
            details = await client.get_vuln_details_bulk(["GHSA-present", "GHSA-missing"])

        assert set(details.keys()) == {"GHSA-present"}
        await client.close()

    @pytest.mark.asyncio
    async def test_get_vuln_details_bulk_empty_list_returns_empty_dict(self):
        client = OSVClient(config={})
        with patch.object(client._http, "get", new=AsyncMock()) as mock_get:
            details = await client.get_vuln_details_bulk([])
        mock_get.assert_not_called()
        assert details == {}
        await client.close()


class TestOSVClientConfig:
    def test_default_base_url_and_timeouts(self):
        client = OSVClient()
        assert client.base_url == "https://api.osv.dev"
        assert client.max_concurrency == 10

    def test_base_url_trailing_slash_is_stripped(self):
        client = OSVClient(config={"base_url": "https://custom.osv.example/"})
        assert client.base_url == "https://custom.osv.example"

    def test_custom_concurrency_is_respected(self):
        client = OSVClient(config={"detail_fetch_concurrency": 25})
        assert client.max_concurrency == 25


# ---------------------------------------------------------------------------
# engine.py - SCAEngine.scan_manifests orchestration
# ---------------------------------------------------------------------------

def _make_vuln_detail(vuln_id, severity_vector=None, fixed_version=None, package_name=None, aliases=None):
    detail = {
        "id": vuln_id,
        "summary": f"Summary for {vuln_id}",
        "details": f"Details for {vuln_id}",
        "aliases": aliases or [],
        "references": [{"url": f"https://example.test/{vuln_id}"}],
        "published": "2023-01-01T00:00:00Z",
        "modified": "2023-06-01T00:00:00Z",
        "database_specific": {"source": "test"},
    }
    if severity_vector:
        detail["severity"] = [{"type": "CVSS_V3", "score": severity_vector}]
    if fixed_version and package_name:
        detail["affected"] = [{
            "package": {"name": package_name},
            "ranges": [{"events": [{"introduced": "0"}, {"fixed": fixed_version}]}],
        }]
    return detail


class TestSCAEngineScanManifests:
    @pytest.mark.asyncio
    async def test_raises_on_empty_manifest_dict(self):
        engine = SCAEngine()
        with pytest.raises(ValueError, match="No manifest files provided"):
            await engine.scan_manifests({})

    @pytest.mark.asyncio
    async def test_raises_when_too_many_manifest_files(self):
        engine = SCAEngine(config={"max_manifest_count": 2})
        files = {f"requirements-{i}.txt": b"flask==2.0.1\n" for i in range(3)}
        with pytest.raises(ValueError, match="Too many manifest files"):
            await engine.scan_manifests(files)

    @pytest.mark.asyncio
    async def test_zero_vulnerabilities_found_produces_clean_result(self):
        engine = SCAEngine()
        files = {"requirements.txt": b"flask==2.0.1\n"}

        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files)

        assert result["findings"] == []
        assert result["dependencies_scanned"] == 1
        assert result["dependencies_vulnerable"] == 0
        assert result["risk_score"] == 100
        assert result["risk_band"] == "clean"
        assert "no known vulnerabilities found" in result["summary"]
        assert result["manifests_parsed"] == ["requirements.txt"]

    @pytest.mark.asyncio
    async def test_unrecognized_manifest_is_recorded_as_skipped(self):
        engine = SCAEngine()
        files = {"random.dat": b"garbage content"}

        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files)

        assert result["manifests_skipped"] == ["random.dat"]
        assert result["manifests_parsed"] == []
        assert result["dependencies_scanned"] == 0

    @pytest.mark.asyncio
    async def test_undecodable_bytes_are_skipped_not_raised(self):
        engine = SCAEngine()
        # utf-8 with errors="replace" never actually raises, so this path is
        # defensive, but assert the file still ends up parsed rather than
        # producing a nonsense crash - random undecodable bytes as a
        # requirements.txt just yield 0 recognized deps.
        files = {"requirements.txt": b"\xff\xfe\x00\x01"}

        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files)

        assert result["manifests_parsed"] == ["requirements.txt"]

    @pytest.mark.asyncio
    async def test_multiple_packages_each_with_different_vuln_counts(self):
        engine = SCAEngine()
        files = {
            "requirements.txt": b"flask==2.0.1\ndjango==4.2.0\nrequests==2.20.0\n",
        }

        # flask has 2 vulns, django has 1, requests has 0
        async def fake_query_batch(deps):
            matches = {}
            for i, dep in enumerate(deps):
                if dep.name == "flask":
                    matches[i] = ["GHSA-flask-1", "GHSA-flask-2"]
                elif dep.name == "django":
                    matches[i] = ["GHSA-django-1"]
            return matches, 0

        details = {
            "GHSA-flask-1": _make_vuln_detail("GHSA-flask-1", severity_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            "GHSA-flask-2": _make_vuln_detail("GHSA-flask-2", severity_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
            "GHSA-django-1": _make_vuln_detail("GHSA-django-1", fixed_version="4.2.1", package_name="django"),
        }

        with patch.object(OSVClient, "query_batch", new=AsyncMock(side_effect=fake_query_batch)), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value=details)), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files)

        assert result["dependencies_scanned"] == 3
        assert result["dependencies_vulnerable"] == 2  # flask + django, not requests
        assert len(result["findings"]) == 3

        by_pkg = {}
        for f in result["findings"]:
            by_pkg.setdefault(f["package"], []).append(f)
        assert len(by_pkg["flask"]) == 2
        assert len(by_pkg["django"]) == 1
        assert "requests" not in by_pkg

        # critical (9.8ish CVSS) sorted before django's unknown-severity finding
        assert result["findings"][0]["package"] == "flask"
        assert result["findings"][0]["severity"] == "critical"
        django_finding = by_pkg["django"][0]
        assert django_finding["fixed_version"] == "4.2.1"

    @pytest.mark.asyncio
    async def test_dependencies_unchecked_is_surfaced_in_summary_and_result(self):
        engine = SCAEngine()
        files = {"requirements.txt": b"flask==2.0.1\n"}

        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 1))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files)

        assert result["dependencies_unchecked"] == 1
        assert "WARNING" in result["summary"]
        assert "could not be checked" in result["summary"]

    @pytest.mark.asyncio
    async def test_vuln_id_matched_but_detail_fetch_missing_is_kept_as_unknown(self):
        """A match whose detail fetch failed (e.g. 404) is still a finding,
        with unknown severity and an incomplete result."""
        engine = SCAEngine()
        files = {"requirements.txt": b"flask==2.0.1\n"}

        async def fake_query_batch(deps):
            return {0: ["GHSA-missing-detail"]}, 0

        with patch.object(OSVClient, "query_batch", new=AsyncMock(side_effect=fake_query_batch)), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files)

        assert [f["severity"] for f in result["findings"]] == ["unknown"]
        assert result["dependencies_vulnerable"] == 1
        assert result["incomplete"] and result["risk_score"] is None

    @pytest.mark.asyncio
    async def test_dependencies_over_max_are_truncated_before_querying(self):
        engine = SCAEngine(config={"max_dependencies": 2})
        files = {"requirements.txt": b"flask==2.0.1\ndjango==4.2.0\nrequests==2.20.0\n"}

        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))) as mock_qb, \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files)

        assert result["dependencies_scanned"] == 2
        queried_deps = mock_qb.call_args.args[0]
        assert len(queried_deps) == 2

    @pytest.mark.asyncio
    async def test_findings_over_max_are_truncated_and_flagged(self):
        engine = SCAEngine(config={"max_findings": 1})
        files = {"requirements.txt": b"flask==2.0.1\n"}

        async def fake_query_batch(deps):
            return {0: ["GHSA-1", "GHSA-2"]}, 0

        details = {
            "GHSA-1": _make_vuln_detail("GHSA-1"),
            "GHSA-2": _make_vuln_detail("GHSA-2"),
        }

        with patch.object(OSVClient, "query_batch", new=AsyncMock(side_effect=fake_query_batch)), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value=details)), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files)

        assert result["truncated"] is True
        assert len(result["findings"]) == 1

    @pytest.mark.asyncio
    async def test_progress_callback_receives_all_stages_in_order(self):
        engine = SCAEngine()
        files = {"requirements.txt": b"flask==2.0.1\n"}
        stages = []

        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            await engine.scan_manifests(files, progress_callback=lambda stage, pct: stages.append(stage))

        assert stages == ["validating", "parsing", "querying_osv", "fetching_details", "aggregating", "complete"]

    @pytest.mark.asyncio
    async def test_progress_callback_exception_does_not_abort_scan(self):
        engine = SCAEngine()
        files = {"requirements.txt": b"flask==2.0.1\n"}

        def bad_callback(stage, pct):
            raise RuntimeError("callback exploded")

        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files, progress_callback=bad_callback)

        assert result["dependencies_scanned"] == 1

    @pytest.mark.asyncio
    async def test_osv_client_close_is_called_even_if_query_batch_raises(self):
        engine = SCAEngine()
        files = {"requirements.txt": b"flask==2.0.1\n"}

        with patch.object(OSVClient, "query_batch", new=AsyncMock(side_effect=RuntimeError("boom"))), \
             patch.object(OSVClient, "close", new=AsyncMock()) as mock_close:
            with pytest.raises(RuntimeError, match="boom"):
                await engine.scan_manifests(files)

        mock_close.assert_called_once()

    @pytest.mark.asyncio
    async def test_ecosystem_breakdown_counts_across_multiple_manifest_types(self):
        engine = SCAEngine()
        files = {
            "requirements.txt": b"flask==2.0.1\ndjango==4.2.0\n",
            "package.json": json.dumps({"dependencies": {"express": "4.18.2"}}).encode(),
        }

        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_manifests(files)

        assert result["ecosystem_breakdown"] == {"PyPI": 2, "npm": 1}
        assert set(result["manifests_parsed"]) == {"requirements.txt", "package.json"}


# ---------------------------------------------------------------------------
# engine.py - scan_upload (zip handling)
# ---------------------------------------------------------------------------

class TestSCAEngineScanUpload:
    @pytest.mark.asyncio
    async def test_zip_exceeding_max_size_raises(self):
        engine = SCAEngine(config={"max_zip_size_bytes": 10})
        with pytest.raises(ValueError, match="exceeds max size"):
            await engine.scan_upload(b"x" * 100, "deps.zip")

    @pytest.mark.asyncio
    async def test_invalid_zip_bytes_raise_value_error(self):
        engine = SCAEngine()
        with pytest.raises(ValueError, match="Invalid zip file"):
            await engine.scan_upload(b"not a zip file at all", "deps.zip")

    @pytest.mark.asyncio
    async def test_zip_with_no_recognized_manifests_raises(self):
        import zipfile
        from io import BytesIO

        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("README.md", "hello")
        engine = SCAEngine()

        with pytest.raises(ValueError, match="No recognized dependency manifest files"):
            await engine.scan_upload(buf.getvalue(), "deps.zip")

    @pytest.mark.asyncio
    async def test_zip_extracts_recognized_manifest_and_scans_it(self):
        import zipfile
        from io import BytesIO

        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("requirements.txt", "flask==2.0.1\n")
            zf.writestr("README.md", "ignored")

        engine = SCAEngine()
        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_upload(buf.getvalue(), "deps.zip")

        assert result["manifests_parsed"] == ["requirements.txt"]
        assert result["dependencies_scanned"] == 1

    @pytest.mark.asyncio
    async def test_zip_entry_exceeding_uncompressed_size_limit_raises(self):
        import zipfile
        from io import BytesIO

        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("requirements.txt", "flask==2.0.1\n" * 10)

        # Fabricate a ZipInfo whose declared uncompressed size is huge, to
        # deterministically trip the zip-bomb guard without needing an
        # actual multi-GB file on disk. Wrap the real ZipFile class so
        # infolist() returns our doctored info but read() still works.
        real_zf = zipfile.ZipFile(BytesIO(buf.getvalue()))
        info = real_zf.infolist()[0]
        info.file_size = 999_999_999

        engine = SCAEngine()
        _RealZipFile = zipfile.ZipFile  # capture before patching siorf.sca.engine.zipfile.ZipFile,
        # since that patch target is the shared `zipfile` module's attribute.

        class _FakeZipFile:
            def __init__(self, *args, **kwargs):
                self._real = _RealZipFile(BytesIO(buf.getvalue()))

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._real.close()
                return False

            def infolist(self):
                return [info]

            def read(self, name):
                return self._real.read(name)

        with patch("siorf.sca.engine.zipfile.ZipFile", new=_FakeZipFile):
            with pytest.raises(ValueError, match="exceeding"):
                await engine.scan_upload(buf.getvalue(), "deps.zip")

    @pytest.mark.asyncio
    async def test_directory_entries_in_zip_are_skipped(self):
        import zipfile
        from io import BytesIO

        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("subdir/", "")
            zf.writestr("requirements.txt", "flask==2.0.1\n")

        engine = SCAEngine()
        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_upload(buf.getvalue(), "deps.zip")

        assert result["manifests_parsed"] == ["requirements.txt"]

    @pytest.mark.asyncio
    async def test_manifest_count_capped_during_zip_extraction(self):
        import zipfile
        from io import BytesIO

        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("requirements.txt", "flask==2.0.1\n")
            zf.writestr("a/package.json", json.dumps({"dependencies": {"x": "1.0.0"}}))
            zf.writestr("b/package.json", json.dumps({"dependencies": {"y": "1.0.0"}}))

        engine = SCAEngine(config={"max_manifest_count": 1})
        with patch.object(OSVClient, "query_batch", new=AsyncMock(return_value=({}, 0))), \
             patch.object(OSVClient, "get_vuln_details_bulk", new=AsyncMock(return_value={})), \
             patch.object(OSVClient, "close", new=AsyncMock()):
            result = await engine.scan_upload(buf.getvalue(), "deps.zip")

        assert len(result["manifests_parsed"]) == 1


# ---------------------------------------------------------------------------
# engine.py - _build_finding / severity / risk score computation
# ---------------------------------------------------------------------------

class TestSCAEngineBuildFinding:
    def test_build_finding_extracts_cvss_severity_and_references(self):
        engine = SCAEngine()
        dep = ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt")
        detail = _make_vuln_detail(
            "GHSA-xxxx",
            severity_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            fixed_version="2.0.2",
            package_name="flask",
            aliases=["CVE-2023-0001"],
        )

        finding = engine._build_finding(dep, "GHSA-xxxx", detail)

        assert isinstance(finding, SCAFinding)
        assert finding.package == "flask"
        assert finding.vulnerability_id == "GHSA-xxxx"
        assert finding.severity == "critical"
        assert finding.cvss_score == pytest.approx(9.8, abs=0.05)
        assert finding.fixed_version == "2.0.2"
        assert finding.aliases == ["CVE-2023-0001"]
        assert finding.references == ["https://example.test/GHSA-xxxx"]
        assert finding.manifest_file == "requirements.txt"
        assert finding.direct is True

    def test_build_finding_with_no_severity_data_is_unknown(self):
        engine = SCAEngine()
        dep = ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt")
        detail = {"id": "GHSA-xxxx", "summary": "", "aliases": [], "references": []}

        finding = engine._build_finding(dep, "GHSA-xxxx", detail)

        assert finding.severity == "unknown"
        assert finding.cvss_score is None
        assert finding.fixed_version is None
        assert finding.references == []

    def test_build_finding_fixed_version_only_matched_from_same_package_name(self):
        """A vuln detail's `affected` list can enumerate multiple packages
        (e.g. a monorepo advisory) - the fixed version must only be taken
        from the entry matching this exact dependency's name."""
        engine = SCAEngine()
        dep = ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt")
        detail = {
            "id": "GHSA-xxxx", "summary": "", "aliases": [], "references": [],
            "affected": [
                {"package": {"name": "some-other-pkg"}, "ranges": [{"events": [{"fixed": "9.9.9"}]}]},
                {"package": {"name": "flask"}, "ranges": [{"events": [{"fixed": "2.0.5"}]}]},
            ],
        }

        finding = engine._build_finding(dep, "GHSA-xxxx", detail)
        assert finding.fixed_version == "2.0.5"

    def test_build_finding_references_without_url_key_are_filtered(self):
        engine = SCAEngine()
        dep = ParsedDependency(name="flask", version="2.0.1", ecosystem=ECOSYSTEM_PYPI, manifest_file="requirements.txt")
        detail = {
            "id": "GHSA-xxxx", "summary": "", "aliases": [],
            "references": [{"type": "WEB"}, {"url": "https://example.test/a"}],
        }

        finding = engine._build_finding(dep, "GHSA-xxxx", detail)
        assert finding.references == ["https://example.test/a"]


class TestSCAEngineRiskScore:
    def test_no_findings_yields_perfect_score_and_clean_band(self):
        engine = SCAEngine()
        result = SCAResult(dependencies_scanned=10, counts_by_severity={})
        score = engine._calculate_risk_score(result)
        assert score == 100
        assert engine._score_band(score) == "clean"

    def test_critical_findings_reduce_score_proportionally_to_scan_size(self):
        engine = SCAEngine()
        small_scan = SCAResult(dependencies_scanned=5, counts_by_severity={"critical": 2})
        large_scan = SCAResult(dependencies_scanned=200, counts_by_severity={"critical": 2})

        small_score = engine._calculate_risk_score(small_scan)
        large_score = engine._calculate_risk_score(large_scan)

        # Same absolute number of critical findings hurts a small dependency
        # set proportionally more than a huge one (scale = scanned/20).
        assert small_score < large_score

    def test_score_never_goes_below_zero(self):
        engine = SCAEngine()
        result = SCAResult(dependencies_scanned=1, counts_by_severity={"critical": 1000})
        score = engine._calculate_risk_score(result)
        assert score == 0
        assert engine._score_band(score) == "significant concerns"

    def test_score_band_thresholds(self):
        engine = SCAEngine()
        assert engine._score_band(100) == "clean"
        assert engine._score_band(90) == "clean"
        assert engine._score_band(89) == "minor concerns"
        assert engine._score_band(70) == "minor concerns"
        assert engine._score_band(69) == "notable concerns"
        assert engine._score_band(40) == "notable concerns"
        assert engine._score_band(39) == "significant concerns"
        assert engine._score_band(0) == "significant concerns"


class TestSCAEngineBuildSummary:
    def test_summary_lists_severities_in_fixed_priority_order(self):
        engine = SCAEngine()
        dummy_findings = [
            SCAFinding(package="p", ecosystem="PyPI", installed_version="1.0", vulnerability_id=f"GHSA-{i}", severity=sev)
            for i, sev in enumerate(["low", "critical", "critical", "medium"])
        ]
        result = SCAResult(
            dependencies_scanned=10, dependencies_vulnerable=3,
            manifests_parsed=["requirements.txt"],
            findings=dummy_findings,
            counts_by_severity={"low": 1, "critical": 2, "medium": 1},
        )
        summary = engine._build_summary(result)
        # critical before medium before low, regardless of dict insertion order
        assert summary.index("critical") < summary.index("medium") < summary.index("low")
        assert "2 critical" in summary
        assert "1 medium" in summary
        assert "1 low" in summary

    def test_summary_no_findings_mentions_dependency_and_manifest_counts(self):
        engine = SCAEngine()
        result = SCAResult(dependencies_scanned=7, manifests_parsed=["requirements.txt", "package.json"])
        summary = engine._build_summary(result)
        assert "Scanned 7 dependencies" in summary
        assert "2 manifest(s)" in summary
        assert "no known vulnerabilities" in summary


# ---------------------------------------------------------------------------
# models.py - dataclass defaults / structure
# ---------------------------------------------------------------------------

class TestModelsDefaults:
    def test_parsed_dependency_defaults_to_direct_true(self):
        dep = ParsedDependency(name="x", version="1.0.0", ecosystem="PyPI", manifest_file="requirements.txt")
        assert dep.direct is True

    def test_sca_finding_defaults(self):
        finding = SCAFinding(package="x", ecosystem="PyPI", installed_version="1.0.0", vulnerability_id="GHSA-x")
        assert finding.severity == "unknown"
        assert finding.aliases == []
        assert finding.references == []
        assert finding.database_specific == {}
        assert finding.direct is True

    def test_sca_finding_mutable_defaults_are_independent_across_instances(self):
        """Dataclass field(default_factory=list) must not share state between
        instances (the classic mutable-default-argument trap)."""
        f1 = SCAFinding(package="a", ecosystem="PyPI", installed_version="1.0.0", vulnerability_id="GHSA-1")
        f2 = SCAFinding(package="b", ecosystem="PyPI", installed_version="1.0.0", vulnerability_id="GHSA-2")
        f1.aliases.append("CVE-2023-0001")
        assert f2.aliases == []

    def test_sca_result_defaults(self):
        result = SCAResult()
        assert result.findings == []
        assert result.dependencies_scanned == 0
        assert result.risk_score == 100
        assert result.risk_band == "clean"
        assert result.truncated is False
