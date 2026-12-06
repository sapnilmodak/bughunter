"""AWS condition-key evaluation: true/false/unknown context, operators, deny with conditions."""
import pytest

from siorf.identity.collectors import aws
from siorf.identity.conditions import eval_condition
from siorf.identity.engine import ALLOWED, CONDITIONAL, DENIED, IdentityModel, PermissionEngine
from tests.identity.fixtures import arn, aws_doc


def test_operators_and_three_valued_logic():
    ip = {"IpAddress": {"aws:SourceIp": ["10.0.0.0/8", "192.168.1.0/24"]}}
    assert eval_condition(ip, {"aws:SourceIp": "10.2.3.4"}) == (True, [])
    assert eval_condition(ip, {"aws:SourceIp": "8.8.8.8"}) == (False, [])
    assert eval_condition(ip, {}) == (None, ["IpAddress:aws:SourceIp"])                      # unknown context is never "satisfied"
    assert eval_condition({"NotIpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, {"aws:SourceIp": "8.8.8.8"})[0] is True
    assert eval_condition({"Bool": {"aws:MultiFactorAuthPresent": "true"}}, {"aws:MultiFactorAuthPresent": True})[0] is True
    assert eval_condition({"Bool": {"aws:MultiFactorAuthPresent": "true"}}, {"aws:MultiFactorAuthPresent": False})[0] is False
    assert eval_condition({"StringLike": {"aws:PrincipalTag/team": "dev-*"}}, {"aws:PrincipalTag/team": "dev-a"})[0] is True
    assert eval_condition({"StringNotEquals": {"aws:RequestedRegion": ["us-east-1", "eu-west-1"]}}, {"aws:RequestedRegion": "ap-south-1"})[0] is True
    assert eval_condition({"StringNotEquals": {"aws:RequestedRegion": ["us-east-1", "eu-west-1"]}}, {"aws:RequestedRegion": "us-east-1"})[0] is False
    assert eval_condition({"NumericLessThan": {"s3:max-keys": "10"}}, {"s3:max-keys": 5})[0] is True
    assert eval_condition({"ForAnyValue:StringEquals": {"aws:TagKeys": "env"}}, {"aws:TagKeys": ["env", "x"]})[0] is True
    assert eval_condition({"ForAllValues:StringEquals": {"aws:TagKeys": ["env"]}}, {"aws:TagKeys": ["env", "x"]})[0] is False
    assert eval_condition({"DateGreaterThan": {"aws:CurrentTime": "2020-01-01T00:00:00Z"}}, {"aws:CurrentTime": "2021-01-01T00:00:00Z"})[0] is None   # dates not evaluated: stays unknown
    assert eval_condition({"StringEquals": {"s3:prefix": "${aws:username}/"}}, {"s3:prefix": "alice/", "aws:username": "alice"})[0] is True
    assert eval_condition({"StringEquals": {"s3:prefix": "${aws:username}/"}}, {"s3:prefix": "alice/"})[0] is None
    assert eval_condition({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}, "Bool": {"aws:SecureTransport": "true"}}, {"aws:SourceIp": "8.8.8.8"})[0] is False   # one false key decides
    assert eval_condition(None, {}) == (True, [])


@pytest.fixture(scope="module")
def eng():
    return PermissionEngine(IdentityModel.from_bundles([aws.collect(aws_doc(), 1.0)]))


def test_context_turns_conditional_into_allowed_or_denied(eng):
    frank = arn("user", "frank")                                                    # s3:* only from 10.0.0.0/8
    res = "arn:aws:s3:::b/k"
    assert eng.evaluate(frank, "s3:GetObject", res).result == CONDITIONAL           # no context: undecided
    inside = eng.evaluate(frank, "s3:GetObject", res, {"aws:SourceIp": "10.1.1.1"})
    assert inside.result == ALLOWED and "condition holds" in " ".join(inside.trace)
    outside = eng.evaluate(frank, "s3:GetObject", res, {"aws:SourceIp": "203.0.113.9"})
    assert outside.result == DENIED and "condition is false" in " ".join(outside.trace)


def test_conditional_deny_applies_only_when_its_condition_holds():
    doc = {"UserDetailList": [{"UserName": "u", "Arn": arn("user", "u"), "GroupList": [], "AttachedManagedPolicies": [], "UserPolicyList": [
        {"PolicyName": "p", "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"},
                                                               {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}}]}}]}]}
    e = PermissionEngine(IdentityModel.from_bundles([aws.collect(doc, 1.0)]))
    u = arn("user", "u")
    assert e.evaluate(u, "s3:Get*", "*").result == CONDITIONAL                       # the deny might apply
    assert e.evaluate(u, "s3:Get*", "*", {"aws:MultiFactorAuthPresent": "false"}).result == DENIED
    assert e.evaluate(u, "s3:Get*", "*", {"aws:MultiFactorAuthPresent": "true"}).result == ALLOWED
