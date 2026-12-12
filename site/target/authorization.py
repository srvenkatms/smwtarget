"""Resolve application-role assignments only after delegated token verification."""
import uuid

ROLE_PREFIX = "role:"
APPLICATION_ROLES = ("Target.ApproverPublisher", "Target.Approver")
SELF_APPROVAL = "role-authorized-self-approval"


def assignment_principal(value):
    if value in {ROLE_PREFIX + role for role in APPLICATION_ROLES}:
        return value
    if not isinstance(value, str) or str(uuid.UUID(value)) != value:
        raise ValueError("An exact actor ID or supported application-role binding is required")
    return value


def assigned_permissions(actor, roles, assignments):
    result = {}
    for principal in (actor, *(ROLE_PREFIX + role for role in APPLICATION_ROLES if role in roles)):
        for utility, permissions in assignments.get(principal, {}).items():
            result[utility] = tuple(dict.fromkeys((*result.get(utility, ()), *permissions)))
    return result
