def normalize_email(email: str) -> str:
    """Single normalization rule for invitation emails and token emails.

    Lowercasing the local part is technically lossy, but identity providers (Keycloak
    included) treat addresses case-insensitively, and a mismatch here would lock users out.
    """
    return email.strip().lower()
