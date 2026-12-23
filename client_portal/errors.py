"""Domain errors raised by business operations. The HTTP layer maps them to status codes."""


class DomainError(Exception):
    code = "error"
    default_message = "Request failed"

    def __init__(self, message: str | None = None) -> None:
        self.message = message or self.default_message
        super().__init__(self.message)


class NotFoundError(DomainError):
    """The resource does not exist or lies outside the caller's organizations."""

    code = "not_found"
    default_message = "Resource not found"


class PermissionDeniedError(DomainError):
    """The caller is a member of the organization but its role does not allow the action."""

    code = "forbidden"
    default_message = "Your role does not allow this action"


class InvitationNotFoundError(DomainError):
    code = "invitation_invalid"
    default_message = "Invitation code is invalid"


class InvitationExpiredError(DomainError):
    code = "invitation_expired"
    default_message = "Invitation has expired"


class InvitationAlreadyUsedError(DomainError):
    code = "invitation_already_used"
    default_message = "Invitation has already been accepted"


class InvitationRevokedError(DomainError):
    """Revoked, replaced by a newer invitation, or the inviter is no longer an admin."""

    code = "invitation_revoked"
    default_message = "Invitation is no longer valid; ask an organization admin for a new one"


class EmailNotVerifiedError(DomainError):
    code = "email_not_verified"
    default_message = "Verify your email address before accepting invitations"


class EmailMismatchError(DomainError):
    code = "email_mismatch"
    default_message = "Invitation was issued to a different email address"
