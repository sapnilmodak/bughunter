"""
Deep tests for the CSPM (Cloud Security Posture Management) module:
siorf/cspm/{terraform_parser,cloudformation_parser,helm_parser,rules,engine,models}.py

Covers:
  - terraform_parser: native .tf (HCL) and .tf.json parsing, including nested
    blocks, dynamic blocks, lists, malformed input.
  - cloudformation_parser: JSON and YAML templates, intrinsic-function tag
    normalization, malformed input.
  - helm_parser: values.yaml parsing and best-effort template parsing
    (control-flow skip vs. bare-interpolation neutralization), malformed
    input.
  - rules: one violating + one compliant fixture per real implemented rule
    (public_exposure, iam_overpermission, encryption, logging categories),
    asserting on rule_id/severity/resource_name.
  - engine: end-to-end zip-upload orchestration for terraform and
    cloudformation, including a single-file (non-zip) upload, an all-compliant
    input producing zero findings, and file-size/count guard behavior.
"""

import json
import zipfile
from io import BytesIO

import pytest

from siorf.cspm.cloudformation_parser import (
    extract_resources,
    parse_cloudformation_file,
    parse_cloudformation_json,
    parse_cloudformation_yaml,
)
from siorf.cspm.engine import CSPMEngine
from siorf.cspm.helm_parser import (
    parse_values_file,
    try_parse_template_best_effort,
)
from siorf.cspm.rules import check_resource
from siorf.cspm.terraform_parser import (
    parse_tf_json,
    parse_tf_native,
    parse_terraform_file,
)


def _zip_of(files: dict) -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _rule_ids(findings):
    return {f["rule_id"] if isinstance(f, dict) else f.rule_id for f in findings}


def _by_rule(findings, rule_id):
    for f in findings:
        rid = f["rule_id"] if isinstance(f, dict) else f.rule_id
        if rid == rule_id:
            return f
    raise AssertionError(f"rule {rule_id!r} not found in {findings}")


# ===========================================================================
# terraform_parser.py
# ===========================================================================

class TestTerraformParserNative:
    def test_parses_multiple_resource_blocks_with_flat_and_nested_fields(self):
        content = """
        resource "aws_s3_bucket" "data" {
          bucket = "my-data-bucket"
          acl    = "private"
        }

        resource "aws_security_group" "web" {
          name = "web-sg"

          ingress {
            from_port   = 22
            to_port     = 22
            protocol    = "tcp"
            cidr_blocks = ["0.0.0.0/0"]
          }
        }

        resource "aws_db_instance" "db" {
          publicly_accessible = false
          storage_encrypted   = true
        }
        """
        resources, recognized = parse_tf_native(content, "main.tf")
        assert recognized is True
        assert len(resources) == 3

        s3 = next(r for r in resources if r.name == "data")
        assert s3.resource_type == "aws_s3_bucket"
        assert s3.config["bucket"] == "my-data-bucket"
        assert s3.config["acl"] == "private"
        assert s3.source_format == "tf"

        sg = next(r for r in resources if r.name == "web")
        assert sg.resource_type == "aws_security_group"
        ingress = sg.config["ingress"]
        assert isinstance(ingress, dict)
        assert ingress["from_port"] == 22
        assert ingress["to_port"] == 22
        assert ingress["cidr_blocks"] == ["0.0.0.0/0"]

        db = next(r for r in resources if r.name == "db")
        assert db.config["publicly_accessible"] is False
        assert db.config["storage_encrypted"] is True

    def test_repeated_nested_blocks_accumulate_into_a_list(self):
        content = """
        resource "aws_security_group" "multi" {
          ingress {
            from_port   = 22
            to_port     = 22
            cidr_blocks = ["10.0.0.0/8"]
          }
          ingress {
            from_port   = 443
            to_port     = 443
            cidr_blocks = ["0.0.0.0/0"]
          }
        }
        """
        resources, _ = parse_tf_native(content, "sg.tf")
        sg = resources[0]
        ingress = sg.config["ingress"]
        assert isinstance(ingress, list)
        assert len(ingress) == 2
        assert ingress[0]["from_port"] == 22
        assert ingress[1]["from_port"] == 443

    def test_dynamic_block_unwraps_content_and_uses_label_as_key(self):
        content = """
        resource "aws_security_group" "dyn" {
          dynamic "ingress" {
            for_each = var.rules
            content {
              from_port   = 3389
              to_port     = 3389
              cidr_blocks = ["0.0.0.0/0"]
            }
          }
        }
        """
        resources, _ = parse_tf_native(content, "dyn.tf")
        sg = resources[0]
        ingress = sg.config["ingress"]
        assert isinstance(ingress, dict)
        assert ingress["from_port"] == 3389
        assert ingress["cidr_blocks"] == ["0.0.0.0/0"]

    def test_number_and_bool_literal_coercion(self):
        content = """
        resource "aws_instance" "web" {
          associate_public_ip_address = true
          count_field = 3
          ratio = 1.5
        }
        """
        resources, _ = parse_tf_native(content, "num.tf")
        cfg = resources[0].config
        assert cfg["associate_public_ip_address"] is True
        assert cfg["count_field"] == 3
        assert isinstance(cfg["count_field"], int)
        assert cfg["ratio"] == 1.5

    def test_inline_list_and_multiline_list_parsing(self):
        content = """
        resource "aws_security_group" "lists" {
          cidr_blocks = ["1.2.3.4/32", "5.6.7.8/32"]
          extra_cidrs = [
            "9.9.9.9/32",
            "10.10.10.10/32"
          ]
        }
        """
        resources, _ = parse_tf_native(content, "lists.tf")
        cfg = resources[0].config
        assert cfg["cidr_blocks"] == ["1.2.3.4/32", "5.6.7.8/32"]
        assert cfg["extra_cidrs"] == ["9.9.9.9/32", "10.10.10.10/32"]

    def test_variable_interpolation_values_are_skipped_not_guessed(self):
        # Values requiring evaluation (var.x, jsonencode(), etc.) can't be
        # captured by the literal-value regexes - they should simply be
        # absent from config, not present with a wrong/guessed value.
        content = """
        resource "aws_s3_bucket" "templated" {
          bucket = var.bucket_name
          acl    = "private"
        }
        """
        resources, _ = parse_tf_native(content, "var.tf")
        cfg = resources[0].config
        assert "bucket" not in cfg
        assert cfg["acl"] == "private"

    def test_comments_are_stripped(self):
        content = """
        # this is a comment
        resource "aws_s3_bucket" "commented" {
          acl = "private" # inline comment
          // another style
        }
        """
        resources, _ = parse_tf_native(content, "comments.tf")
        assert len(resources) == 1
        assert resources[0].config["acl"] == "private"

    def test_no_resource_blocks_returns_empty_but_recognized(self):
        content = "variable \"foo\" {\n  default = \"bar\"\n}\n"
        resources, recognized = parse_tf_native(content, "vars.tf")
        assert recognized is True
        assert resources == []

    def test_malformed_unclosed_block_does_not_crash(self):
        content = """
        resource "aws_s3_bucket" "broken" {
          acl = "private"
        """
        # No closing brace - parser should not raise, just consume to EOF.
        resources, recognized = parse_tf_native(content, "broken.tf")
        assert recognized is True
        assert len(resources) == 1
        assert resources[0].config.get("acl") == "private"


class TestTerraformParserJson:
    def test_parses_tf_json_resources(self):
        content = json.dumps({
            "resource": {
                "aws_s3_bucket": {
                    "data": {"bucket": "my-bucket", "acl": "public-read"}
                },
                "aws_db_instance": {
                    "db": {"publicly_accessible": True}
                },
            }
        })
        resources, recognized = parse_tf_json(content, "main.tf.json")
        assert recognized is True
        assert len(resources) == 2
        s3 = next(r for r in resources if r.resource_type == "aws_s3_bucket")
        assert s3.name == "data"
        assert s3.config["acl"] == "public-read"
        assert s3.source_format == "tf.json"

    def test_tf_json_wraps_body_in_list(self):
        # Terraform's JSON syntax wraps each resource body in a one-element
        # list to mirror HCL's repeated-block shape.
        content = json.dumps({
            "resource": {
                "aws_instance": {
                    "web": [{"associate_public_ip_address": True}]
                }
            }
        })
        resources, _ = parse_tf_json(content, "wrapped.tf.json")
        assert resources[0].config["associate_public_ip_address"] is True

    def test_malformed_json_returns_not_recognized(self):
        resources, recognized = parse_tf_json("{not valid json", "broken.tf.json")
        assert recognized is False
        assert resources == []

    def test_json_without_resource_key_returns_empty(self):
        resources, recognized = parse_tf_json(json.dumps({"variable": {}}), "vars.tf.json")
        assert recognized is True
        assert resources == []


class TestParseTerraformFileDispatch:
    def test_dispatches_tf_json_by_suffix(self):
        content = json.dumps({"resource": {"aws_s3_bucket": {"b": {"acl": "private"}}}})
        resources, recognized = parse_terraform_file("x.tf.json", content)
        assert recognized is True
        assert resources[0].resource_type == "aws_s3_bucket"

    def test_dispatches_native_tf_by_suffix(self):
        resources, recognized = parse_terraform_file(
            "x.tf", 'resource "aws_s3_bucket" "b" {\n  acl = "private"\n}\n'
        )
        assert recognized is True
        assert resources[0].resource_type == "aws_s3_bucket"

    def test_unrecognized_extension_returns_not_recognized(self):
        resources, recognized = parse_terraform_file("x.txt", "irrelevant")
        assert recognized is False
        assert resources == []


# ===========================================================================
# cloudformation_parser.py
# ===========================================================================

class TestCloudFormationParserJson:
    def test_parses_json_template_with_multiple_resources(self):
        template = {
            "Resources": {
                "MyBucket": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {"AccessControl": "PublicRead"},
                },
                "MyDb": {
                    "Type": "AWS::RDS::DBInstance",
                    "Properties": {"PubliclyAccessible": True},
                },
            }
        }
        data, recognized = parse_cloudformation_json(json.dumps(template), "t.json")
        assert recognized is True
        resources = extract_resources(data)
        assert len(resources) == 2
        logical_ids = {r[0] for r in resources}
        assert logical_ids == {"MyBucket", "MyDb"}
        bucket = next(r for r in resources if r[0] == "MyBucket")
        assert bucket[1] == "AWS::S3::Bucket"
        assert bucket[2]["AccessControl"] == "PublicRead"

    def test_malformed_json_returns_not_recognized(self):
        data, recognized = parse_cloudformation_json("{not json", "broken.json")
        assert recognized is False
        assert data == {}

    def test_json_without_resources_key_returns_not_recognized(self):
        data, recognized = parse_cloudformation_json(json.dumps({"foo": "bar"}), "t.json")
        assert recognized is False


class TestCloudFormationParserYaml:
    def test_parses_yaml_template_with_intrinsic_tags(self):
        content = """
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Sub "my-bucket-${AWS::Region}"
      AccessControl: Private
  MyRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: "*"
"""
        data, recognized = parse_cloudformation_yaml(content, "t.yaml")
        assert recognized is True
        resources = extract_resources(data)
        assert len(resources) == 2
        bucket = next(r for r in resources if r[0] == "MyBucket")
        # !Sub normalized to {"Fn::Sub": "..."}
        assert bucket[2]["BucketName"] == {"Fn::Sub": "my-bucket-${AWS::Region}"}

    def test_ref_tag_normalizes_to_long_form(self):
        content = """
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref SomeParam
"""
        data, recognized = parse_cloudformation_yaml(content, "t.yaml")
        assert recognized is True
        resources = extract_resources(data)
        assert resources[0][2]["BucketName"] == {"Ref": "SomeParam"}

    def test_getatt_tag_splits_on_dot(self):
        content = """
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      Arn: !GetAtt MyBucket.Arn
"""
        data, recognized = parse_cloudformation_yaml(content, "t.yaml")
        resources = extract_resources(data)
        assert resources[0][2]["Arn"] == {"Fn::GetAtt": ["MyBucket", "Arn"]}

    def test_malformed_yaml_returns_not_recognized(self):
        content = "Resources:\n  Bad: [unclosed\n"
        data, recognized = parse_cloudformation_yaml(content, "broken.yaml")
        assert recognized is False
        assert data == {}

    def test_yaml_without_resources_key_returns_not_recognized(self):
        data, recognized = parse_cloudformation_yaml("Parameters:\n  Foo: {}\n", "t.yaml")
        assert recognized is False


class TestParseCloudFormationFileDispatch:
    def test_dispatches_json_by_extension(self):
        content = json.dumps({"Resources": {"A": {"Type": "X", "Properties": {}}}})
        data, recognized = parse_cloudformation_file("t.json", content)
        assert recognized is True

    def test_dispatches_yaml_by_extension(self):
        content = "Resources:\n  A:\n    Type: X\n    Properties: {}\n"
        data, recognized = parse_cloudformation_file("t.yaml", content)
        assert recognized is True
        data2, recognized2 = parse_cloudformation_file("t.yml", content)
        assert recognized2 is True

    def test_unrecognized_extension(self):
        data, recognized = parse_cloudformation_file("t.txt", "irrelevant")
        assert recognized is False
        assert data == {}

    def test_extract_resources_skips_non_dict_definitions(self):
        template = {"Resources": {"Bad": "not-a-dict", "Good": {"Type": "X", "Properties": {}}}}
        resources = extract_resources(template)
        assert len(resources) == 1
        assert resources[0][0] == "Good"


# ===========================================================================
# helm_parser.py
# ===========================================================================

class TestHelmValuesParser:
    def test_parses_plain_values_yaml(self):
        content = """
image:
  repository: nginx
  tag: "1.25"
service:
  type: ClusterIP
securityContext:
  runAsNonRoot: true
"""
        values, recognized = parse_values_file(content, "values.yaml")
        assert recognized is True
        assert values["image"]["repository"] == "nginx"
        assert values["securityContext"]["runAsNonRoot"] is True

    def test_multi_document_values_merge(self):
        content = "a: 1\n---\nb: 2\n"
        values, recognized = parse_values_file(content, "values.yaml")
        assert recognized is True
        assert values == {"a": 1, "b": 2}

    def test_malformed_yaml_returns_not_recognized(self):
        content = "a: [unclosed\n"
        values, recognized = parse_values_file(content, "values.yaml")
        assert recognized is False
        assert values == {}


class TestHelmTemplateBestEffort:
    def test_bare_interpolation_neutralized_and_parsed(self):
        content = """
apiVersion: v1
kind: Pod
metadata:
  name: {{ .Values.name }}
spec:
  containers:
    - name: app
      image: {{ .Values.image.repository }}:{{ .Values.image.tag }}
"""
        docs, was_best_effort = try_parse_template_best_effort(content, "templates/pod.yaml")
        assert was_best_effort is True
        assert len(docs) == 1
        assert docs[0]["kind"] == "Pod"
        assert docs[0]["metadata"]["name"] == "__TEMPLATE_VALUE__"
        assert docs[0]["spec"]["containers"][0]["image"] == "__TEMPLATE_VALUE__"

    def test_control_flow_causes_whole_file_skip(self):
        content = """
{{- if .Values.enabled }}
apiVersion: v1
kind: Pod
{{- end }}
"""
        docs, was_best_effort = try_parse_template_best_effort(content, "templates/cond.yaml")
        assert was_best_effort is False
        assert docs == []

    def test_range_control_flow_causes_skip(self):
        content = "{{ range .Values.items }}\nname: {{ . }}\n{{ end }}\n"
        docs, was_best_effort = try_parse_template_best_effort(content, "templates/range.yaml")
        assert was_best_effort is False

    def test_plain_manifest_no_templating_parses_normally(self):
        content = """
apiVersion: v1
kind: Service
metadata:
  name: static-svc
spec:
  type: ClusterIP
"""
        docs, was_best_effort = try_parse_template_best_effort(content, "templates/svc.yaml")
        assert was_best_effort is True
        assert docs[0]["metadata"]["name"] == "static-svc"

    def test_malformed_yaml_after_neutralization_returns_not_best_effort(self):
        # A tab character used for indentation is invalid YAML regardless of
        # templating; neutralization still runs but the resulting document
        # is still structurally broken, so parsing fails cleanly rather than
        # raising.
        content = "key: value\n\t- bad indent: {{ .Values.x }}\n"
        docs, was_best_effort = try_parse_template_best_effort(content, "templates/bad.yaml")
        assert was_best_effort is False
        assert docs == []

    def test_key_with_multiple_interpolations_on_one_line_stays_valid_yaml(self):
        # `_KEY_WITH_INTERPOLATED_VALUE_RE` replaces the WHOLE value after
        # the first top-level colon with one placeholder scalar - this is
        # the common Helm `image: {{ .repo }}:{{ .tag }}` shape the module's
        # docstring calls out explicitly as the motivating case.
        content = "image: {{ .Values.image.repository }}:{{ .Values.image.tag }}\n"
        docs, was_best_effort = try_parse_template_best_effort(content, "templates/image.yaml")
        assert was_best_effort is True
        assert docs == [{"image": "__TEMPLATE_VALUE__"}]


# ===========================================================================
# rules.py - one violating + one compliant fixture per real rule
# ===========================================================================

class TestPublicExposureRules:
    def test_s3_public_acl_fires_for_public_read(self):
        findings = check_resource("aws_s3_bucket", "data", {"acl": "public-read"}, "main.tf")
        hit = _by_rule(findings, "s3_public_acl")
        assert hit.severity == "critical"
        assert hit.category == "public_exposure"
        assert hit.resource_name == "data"

    def test_s3_public_acl_does_not_fire_for_private(self):
        findings = check_resource("aws_s3_bucket", "data", {"acl": "private"}, "main.tf")
        assert "s3_public_acl" not in _rule_ids(findings)

    def test_s3_public_access_block_disabled_fires(self):
        findings = check_resource(
            "aws_s3_bucket", "data", {"block_public_acls": False}, "main.tf"
        )
        hit = _by_rule(findings, "s3_public_access_block_disabled")
        assert hit.severity == "high"

    def test_s3_public_access_block_disabled_fires_for_cfn_shape(self):
        findings = check_resource(
            "AWS::S3::Bucket", "MyBucket",
            {"PublicAccessBlockConfiguration": {"BlockPublicAcls": False}}, "t.json",
        )
        assert "s3_public_access_block_disabled" in _rule_ids(findings)

    def test_s3_public_access_block_not_disabled_is_compliant(self):
        findings = check_resource(
            "aws_s3_bucket", "data", {"block_public_acls": True}, "main.tf"
        )
        assert "s3_public_access_block_disabled" not in _rule_ids(findings)

    def test_security_group_open_ingress_fires_for_0_0_0_0(self):
        config = {
            "ingress": {"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}
        }
        findings = check_resource("aws_security_group", "web", config, "main.tf")
        hit = _by_rule(findings, "security_group_open_ingress")
        assert hit.severity == "critical"
        assert "22" in hit.description

    def test_security_group_scoped_cidr_is_compliant(self):
        config = {
            "ingress": {"from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]}
        }
        findings = check_resource("aws_security_group", "web", config, "main.tf")
        assert "security_group_open_ingress" not in _rule_ids(findings)

    def test_security_group_open_ingress_fires_for_cfn_shape(self):
        config = {
            "SecurityGroupIngress": [
                {"CidrIp": "0.0.0.0/0", "FromPort": 3389, "ToPort": 3389}
            ]
        }
        findings = check_resource("AWS::EC2::SecurityGroup", "rdp-sg", config, "t.json")
        hit = _by_rule(findings, "security_group_open_ingress")
        assert "3389" in hit.description

    def test_security_group_open_ingress_fires_for_list_of_ingress_rules(self):
        config = {
            "ingress": [
                {"from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8"]},
                {"from_port": 3389, "to_port": 3389, "cidr_blocks": ["0.0.0.0/0"]},
            ]
        }
        findings = check_resource("aws_security_group", "multi", config, "main.tf")
        hits = [f for f in findings if f.rule_id == "security_group_open_ingress"]
        assert len(hits) == 1
        assert "3389" in hits[0].description

    def test_rds_publicly_accessible_fires(self):
        findings = check_resource(
            "aws_db_instance", "db", {"publicly_accessible": True}, "main.tf"
        )
        hit = _by_rule(findings, "rds_publicly_accessible")
        assert hit.severity == "critical"

    def test_rds_not_publicly_accessible_is_compliant(self):
        findings = check_resource(
            "aws_db_instance", "db", {"publicly_accessible": False}, "main.tf"
        )
        assert "rds_publicly_accessible" not in _rule_ids(findings)

    def test_ec2_public_ip_assigned_fires(self):
        findings = check_resource(
            "aws_instance", "web", {"associate_public_ip_address": True}, "main.tf"
        )
        hit = _by_rule(findings, "ec2_public_ip_assigned")
        assert hit.severity == "medium"

    def test_ec2_public_ip_not_assigned_is_compliant(self):
        findings = check_resource(
            "aws_instance", "web", {"associate_public_ip_address": False}, "main.tf"
        )
        assert "ec2_public_ip_assigned" not in _rule_ids(findings)

    def test_db_instance_not_treated_as_generic_instance(self):
        # aws_db_instance contains "instance" but must not also trigger the
        # generic EC2 "instance" rule branch (the rule explicitly excludes
        # db_instance/security_group from that branch).
        findings = check_resource(
            "aws_db_instance", "db",
            {"publicly_accessible": True, "associate_public_ip_address": True},
            "main.tf",
        )
        assert "ec2_public_ip_assigned" not in _rule_ids(findings)


class TestIamOverpermissionRules:
    def _policy(self, effect="Allow", action="*", resource="*"):
        return {
            "policy": json.dumps({
                "Statement": [{"Effect": effect, "Action": action, "Resource": resource}]
            })
        }

    def test_iam_wildcard_policy_fires_for_action_and_resource_star(self):
        findings = check_resource("aws_iam_role_policy", "admin", self._policy(), "main.tf")
        hit = _by_rule(findings, "iam_wildcard_policy")
        assert hit.severity == "critical"

    def test_iam_wildcard_action_fires_for_scoped_resource(self):
        config = self._policy(resource="arn:aws:s3:::my-bucket/*")
        findings = check_resource("aws_iam_role_policy", "scoped", config, "main.tf")
        hit = _by_rule(findings, "iam_wildcard_action")
        assert hit.severity == "high"
        assert "iam_wildcard_policy" not in _rule_ids(findings)

    def test_iam_wildcard_resource_fires_for_scoped_action(self):
        config = self._policy(action="s3:GetObject")
        findings = check_resource("aws_iam_role_policy", "scoped2", config, "main.tf")
        hit = _by_rule(findings, "iam_wildcard_resource")
        assert hit.severity == "medium"

    def test_scoped_action_and_resource_is_compliant(self):
        config = self._policy(action="s3:GetObject", resource="arn:aws:s3:::my-bucket/*")
        findings = check_resource("aws_iam_role_policy", "clean", config, "main.tf")
        assert findings == []

    def test_deny_effect_does_not_fire(self):
        config = self._policy(effect="Deny")
        findings = check_resource("aws_iam_role_policy", "denied", config, "main.tf")
        assert findings == []

    def test_iam_rule_ignores_non_iam_resource_types(self):
        # Even with a wildcard policy shape, non-IAM resource types must not
        # trigger the IAM checks (rt must contain "iam").
        config = self._policy()
        findings = check_resource("aws_s3_bucket", "not-iam", config, "main.tf")
        assert "iam_wildcard_policy" not in _rule_ids(findings)

    def test_cloudformation_policy_document_native_dict_shape(self):
        config = {
            "PolicyDocument": {
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
            }
        }
        findings = check_resource("AWS::IAM::Policy", "AdminPolicy", config, "t.json")
        hit = _by_rule(findings, "iam_wildcard_policy")
        assert hit.resource_name == "AdminPolicy"

    def test_cloudformation_policies_list_shape(self):
        config = {
            "Policies": [
                {
                    "PolicyName": "inline",
                    "PolicyDocument": {
                        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                    },
                }
            ]
        }
        findings = check_resource("AWS::IAM::Role", "MyRole", config, "t.json")
        assert "iam_wildcard_policy" in _rule_ids(findings)

    def test_malformed_policy_json_string_is_skipped_not_guessed(self):
        config = {"policy": "{not valid json"}
        findings = check_resource("aws_iam_role_policy", "broken", config, "main.tf")
        assert findings == []


class TestEncryptionRules:
    def test_s3_encryption_not_configured_fires(self):
        findings = check_resource("aws_s3_bucket", "data", {}, "main.tf")
        hit = _by_rule(findings, "s3_encryption_not_configured")
        assert hit.severity == "medium"

    def test_s3_encryption_configured_is_compliant(self):
        config = {"server_side_encryption_configuration": {"rule": {}}}
        findings = check_resource("aws_s3_bucket", "data", config, "main.tf")
        assert "s3_encryption_not_configured" not in _rule_ids(findings)

    def test_rds_storage_not_encrypted_fires_when_explicitly_false(self):
        findings = check_resource(
            "aws_db_instance", "db", {"storage_encrypted": False}, "main.tf"
        )
        hit = _by_rule(findings, "rds_storage_not_encrypted")
        assert hit.severity == "high"

    def test_rds_storage_encryption_not_set_fires_when_absent(self):
        findings = check_resource("aws_db_instance", "db", {}, "main.tf")
        hit = _by_rule(findings, "rds_storage_encryption_not_set")
        assert hit.severity == "low"

    def test_rds_storage_encrypted_true_is_compliant(self):
        findings = check_resource(
            "aws_db_instance", "db", {"storage_encrypted": True}, "main.tf"
        )
        assert "rds_storage_not_encrypted" not in _rule_ids(findings)
        assert "rds_storage_encryption_not_set" not in _rule_ids(findings)

    def test_ebs_volume_not_encrypted_fires(self):
        findings = check_resource("aws_ebs_volume", "vol", {"encrypted": False}, "main.tf")
        hit = _by_rule(findings, "ebs_volume_not_encrypted")
        assert hit.severity == "high"

    def test_ebs_volume_encrypted_is_compliant(self):
        findings = check_resource("aws_ebs_volume", "vol", {"encrypted": True}, "main.tf")
        assert "ebs_volume_not_encrypted" not in _rule_ids(findings)

    def test_cloudformation_encryption_shapes(self):
        findings = check_resource("AWS::EC2::Volume", "MyVolume", {"Encrypted": False}, "t.json")
        assert "ebs_volume_not_encrypted" in _rule_ids(findings)
        findings2 = check_resource(
            "AWS::RDS::DBInstance", "MyDb", {"StorageEncrypted": False}, "t.json"
        )
        assert "rds_storage_not_encrypted" in _rule_ids(findings2)


class TestLoggingRules:
    def test_cloudtrail_logging_disabled_fires(self):
        findings = check_resource(
            "aws_cloudtrail", "trail", {"enable_logging": False}, "main.tf"
        )
        hit = _by_rule(findings, "cloudtrail_logging_disabled")
        assert hit.severity == "high"

    def test_cloudtrail_logging_default_true_is_compliant(self):
        # enable_logging defaults to True when absent per the rule's `default=True`.
        findings = check_resource("aws_cloudtrail", "trail", {}, "main.tf")
        assert "cloudtrail_logging_disabled" not in _rule_ids(findings)

    def test_cloudtrail_validation_disabled_fires(self):
        findings = check_resource(
            "aws_cloudtrail", "trail", {"enable_log_file_validation": False}, "main.tf"
        )
        hit = _by_rule(findings, "cloudtrail_validation_disabled")
        assert hit.severity == "medium"

    def test_cloudtrail_cfn_shape(self):
        findings = check_resource(
            "AWS::CloudTrail::Trail", "MyTrail", {"IsLogging": False}, "t.json"
        )
        assert "cloudtrail_logging_disabled" in _rule_ids(findings)

    def test_s3_access_logging_not_configured_fires(self):
        findings = check_resource("aws_s3_bucket", "data", {}, "main.tf")
        hit = _by_rule(findings, "s3_access_logging_not_configured")
        assert hit.severity == "low"

    def test_s3_access_logging_configured_is_compliant(self):
        config = {"logging": {"target_bucket": "log-bucket"}}
        findings = check_resource("aws_s3_bucket", "data", config, "main.tf")
        assert "s3_access_logging_not_configured" not in _rule_ids(findings)


class TestFullyCompliantResourcesProduceZeroFindings:
    def test_compliant_s3_bucket(self):
        config = {
            "acl": "private",
            "block_public_acls": True,
            "server_side_encryption_configuration": {"rule": {}},
            "logging": {"target_bucket": "logs"},
        }
        findings = check_resource("aws_s3_bucket", "clean-bucket", config, "main.tf")
        assert findings == []

    def test_compliant_rds_instance(self):
        config = {"publicly_accessible": False, "storage_encrypted": True}
        findings = check_resource("aws_db_instance", "clean-db", config, "main.tf")
        assert findings == []

    def test_compliant_security_group(self):
        config = {
            "ingress": {"from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/8"]}
        }
        findings = check_resource("aws_security_group", "clean-sg", config, "main.tf")
        assert findings == []


# ===========================================================================
# engine.py - end-to-end orchestration
# ===========================================================================

TF_VIOLATING = """
resource "aws_s3_bucket" "data" {
  acl = "public-read"
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "db" {
  publicly_accessible = true
  storage_encrypted   = false
}
"""

TF_COMPLIANT = """
resource "aws_s3_bucket" "data" {
  acl = "private"
  server_side_encryption_configuration {
    rule {}
  }
  logging {
    target_bucket = "log-bucket"
  }
}

resource "aws_security_group" "web" {
  ingress {
    from_port   = 443
    to_port     = 443
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_db_instance" "db" {
  publicly_accessible = false
  storage_encrypted   = true
}
"""

CFN_VIOLATING = json.dumps({
    "Resources": {
        "MyBucket": {
            "Type": "AWS::S3::Bucket",
            "Properties": {"AccessControl": "PublicRead"},
        },
        "MyRole": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "PolicyDocument": {
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                }
            },
        },
    }
})

CFN_COMPLIANT = json.dumps({
    "Resources": {
        "MyBucket": {
            "Type": "AWS::S3::Bucket",
            "Properties": {
                "AccessControl": "Private",
                "BucketEncryption": {"rule": {}},
                "LoggingConfiguration": {"DestinationBucketName": "logs"},
            },
        },
    }
})


@pytest.mark.asyncio
class TestEngineTerraform:
    async def test_scan_terraform_zip_finds_expected_violations(self):
        engine = CSPMEngine()
        zip_bytes = _zip_of({"main.tf": TF_VIOLATING})
        result = await engine.scan_terraform(zip_bytes, "main.tf.zip")

        assert result["scan_mode"] == "terraform"
        assert result["resources_scanned"] == 3
        assert result["files_parsed"] == ["main.tf"]
        assert result["files_skipped"] == []
        rule_ids = {f["rule_id"] for f in result["findings"]}
        assert "s3_public_acl" in rule_ids
        assert "security_group_open_ingress" in rule_ids
        assert "rds_publicly_accessible" in rule_ids
        assert "rds_storage_not_encrypted" in rule_ids
        # findings sorted by severity descending - critical first
        severities = [f["severity"] for f in result["findings"]]
        assert severities == sorted(
            severities,
            key=lambda s: {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[s],
            reverse=True,
        )
        assert result["risk_score"] < 100
        assert result["risk_band"] != "clean"

    async def test_scan_terraform_compliant_input_yields_zero_findings(self):
        engine = CSPMEngine()
        zip_bytes = _zip_of({"main.tf": TF_COMPLIANT})
        result = await engine.scan_terraform(zip_bytes, "main.tf.zip")

        assert result["findings"] == []
        assert result["resources_scanned"] == 3
        assert result["risk_score"] == 100
        assert result["risk_band"] == "clean"
        assert "no misconfigurations found" in result["summary"]

    async def test_scan_terraform_single_file_non_zip_upload(self):
        engine = CSPMEngine()
        result = await engine.scan_terraform(TF_VIOLATING.encode("utf-8"), "main.tf")
        assert result["files_parsed"] == ["main.tf"]
        assert result["resources_scanned"] == 3

    async def test_scan_terraform_skips_unrecognized_files_in_zip(self):
        engine = CSPMEngine()
        zip_bytes = _zip_of({"main.tf": TF_COMPLIANT, "README.md": "hello"})
        result = await engine.scan_terraform(zip_bytes, "bundle.zip")
        # README.md doesn't match _TF_EXTENSIONS so it's never even extracted
        assert result["files_parsed"] == ["main.tf"]
        assert result["files_skipped"] == []

    async def test_scan_terraform_empty_upload_raises(self):
        engine = CSPMEngine()
        with pytest.raises(ValueError):
            await engine.scan_terraform(b"", "empty.tf")

    async def test_scan_terraform_progress_callback_invoked(self):
        engine = CSPMEngine()
        stages = []
        await engine.scan_terraform(
            _zip_of({"main.tf": TF_COMPLIANT}), "main.tf.zip",
            progress_callback=lambda stage, pct: stages.append(stage),
        )
        assert "validating" in stages
        assert "parsing" in stages
        assert "aggregating" in stages


@pytest.mark.asyncio
class TestEngineCloudFormation:
    async def test_scan_cloudformation_zip_finds_expected_violations(self):
        engine = CSPMEngine()
        zip_bytes = _zip_of({"template.json": CFN_VIOLATING})
        result = await engine.scan_cloudformation(zip_bytes, "cfn.zip")

        assert result["scan_mode"] == "cloudformation"
        assert result["resources_scanned"] == 2
        rule_ids = {f["rule_id"] for f in result["findings"]}
        # CloudFormation's AccessControl uses PascalCase-no-hyphen values
        # ("PublicRead"/"PublicReadWrite"); the rule normalizes case and
        # hyphens before comparing, so this must still be detected.
        assert "s3_public_acl" in rule_ids
        assert "iam_wildcard_policy" in rule_ids

    async def test_scan_cloudformation_compliant_input_yields_zero_findings(self):
        engine = CSPMEngine()
        zip_bytes = _zip_of({"template.json": CFN_COMPLIANT})
        result = await engine.scan_cloudformation(zip_bytes, "cfn.zip")
        assert result["findings"] == []
        assert result["risk_score"] == 100
        assert result["risk_band"] == "clean"

    async def test_scan_cloudformation_yaml_file(self):
        engine = CSPMEngine()
        yaml_content = """
Resources:
  MyBucket:
    Type: AWS::S3::Bucket
    Properties:
      AccessControl: PublicRead
"""
        zip_bytes = _zip_of({"template.yaml": yaml_content})
        result = await engine.scan_cloudformation(zip_bytes, "cfn.zip")
        assert result["resources_scanned"] == 1
        rule_ids = {f["rule_id"] for f in result["findings"]}
        assert "s3_public_acl" in rule_ids
        assert "s3_encryption_not_configured" in rule_ids

    async def test_scan_cloudformation_malformed_template_is_skipped(self):
        engine = CSPMEngine()
        zip_bytes = _zip_of({"template.json": "{not valid json"})
        result = await engine.scan_cloudformation(zip_bytes, "cfn.zip")
        assert result["files_parsed"] == []
        assert result["files_skipped"] == ["template.json"]
        assert result["resources_scanned"] == 0
        assert result["findings"] == []


@pytest.mark.asyncio
class TestEngineHelm:
    async def test_scan_helm_values_and_template(self):
        engine = CSPMEngine()
        values_yaml = "iamPolicy:\n  Statement:\n    - Effect: Allow\n      Action: '*'\n      Resource: '*'\n"
        template_yaml = (
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: {{ .Values.name }}\n"
            "spec:\n  containers: []\n"
        )
        zip_bytes = _zip_of({
            "chart/values.yaml": values_yaml,
            "chart/templates/pod.yaml": template_yaml,
        })
        result = await engine.scan_helm(zip_bytes, "chart.zip")
        assert result["scan_mode"] == "helm"
        assert result["resources_scanned"] == 2
        assert result["templates_best_effort"] == 1
        assert set(result["files_parsed"]) == {"chart/values.yaml", "chart/templates/pod.yaml"}

    async def test_scan_helm_control_flow_template_is_skipped(self):
        engine = CSPMEngine()
        template_yaml = "{{- if .Values.enabled }}\nkind: Pod\n{{- end }}\n"
        zip_bytes = _zip_of({"chart/templates/cond.yaml": template_yaml})
        result = await engine.scan_helm(zip_bytes, "chart.zip")
        assert result["files_skipped"] == ["chart/templates/cond.yaml"]
        assert result["resources_scanned"] == 0

    async def test_scan_helm_non_template_non_values_file_is_skipped(self):
        engine = CSPMEngine()
        zip_bytes = _zip_of({"chart/Chart.yaml": "name: mychart\nversion: 1.0.0\n"})
        result = await engine.scan_helm(zip_bytes, "chart.zip")
        assert result["files_skipped"] == ["chart/Chart.yaml"]


@pytest.mark.asyncio
class TestEngineGuards:
    async def test_max_zip_size_enforced(self):
        engine = CSPMEngine(config={"max_zip_size_bytes": 10})
        zip_bytes = _zip_of({"main.tf": TF_COMPLIANT})
        assert len(zip_bytes) > 10
        with pytest.raises(ValueError):
            await engine.scan_terraform(zip_bytes, "main.tf.zip")

    async def test_max_file_count_enforced(self):
        engine = CSPMEngine(config={"max_file_count": 1})
        zip_bytes = _zip_of({"a.tf": TF_COMPLIANT, "b.tf": TF_COMPLIANT})
        with pytest.raises(ValueError):
            await engine.scan_terraform(zip_bytes, "bundle.zip")

    async def test_oversized_individual_file_is_excluded(self):
        engine = CSPMEngine(config={"max_file_size_bytes": 5})
        zip_bytes = _zip_of({"main.tf": TF_COMPLIANT})
        result = await engine.scan_terraform(zip_bytes, "main.tf.zip")
        # File exceeds per-file cap so _extract_files drops it silently
        # (never reaches parse stage, so it's absent from both parsed/skipped)
        assert result["files_parsed"] == []
        assert result["resources_scanned"] == 0

    async def test_non_zip_non_matching_extension_raises(self):
        engine = CSPMEngine()
        with pytest.raises(ValueError):
            await engine.scan_terraform(b"not a zip and not tf content", "notes.txt")

    async def test_zip_slip_path_traversal_entries_ignored(self):
        engine = CSPMEngine()
        buf = BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("../../evil.tf", TF_VIOLATING)
            zf.writestr("safe.tf", TF_COMPLIANT)
        result = await engine.scan_terraform(buf.getvalue(), "bundle.zip")
        assert result["files_parsed"] == ["safe.tf"]
        assert result["resources_scanned"] == 3
