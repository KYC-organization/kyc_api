"""Modèles d'identité utilisateur, MFA, challenges consommés et jetons de compte."""

import uuid
from typing import Any

from django.contrib.auth.base_user import BaseUserManager
from django.contrib.auth.models import AbstractUser
from django.db import models
from django.db.models import F, Q
from django.db.models.functions import Lower
from django.utils import timezone
from django.utils.crypto import salted_hmac


def normalize_email_address(email: str) -> str:
    """Normalise une adresse email en supprimant les espaces et en passant en minuscules."""
    if not isinstance(email, str):
        return ""
    return email.strip().lower()


class UserManager(BaseUserManager["User"]):
    """Manager personnalisé pour les comptes User SikaID par email sans username."""

    use_in_migrations = True

    def _create_user(
        self,
        email: str,
        password: str | None,
        **extra_fields: Any,
    ) -> "User":
        normalized_email = normalize_email_address(email)
        if not normalized_email:
            raise ValueError("The email address must be set.")

        user = self.model(email=normalized_email, **extra_fields)
        if password is None:
            user.set_unusable_password()
        else:
            user.set_password(password)
        user.save(using=self._db)
        return user

    def create_user(
        self,
        email: str,
        password: str | None = None,
        **extra_fields: Any,
    ) -> "User":
        """Crée et persiste un compte utilisateur standard non-staff."""
        extra_fields.setdefault("is_staff", False)
        extra_fields.setdefault("is_superuser", False)
        extra_fields.setdefault("is_internal_staff", False)
        return self._create_user(email, password, **extra_fields)

    def create_superuser(
        self,
        email: str,
        password: str | None = None,
        **extra_fields: Any,
    ) -> "User":
        """Crée un superutilisateur technique Django sans accorder de rôles internes KYC."""
        extra_fields.setdefault("is_staff", True)
        extra_fields.setdefault("is_superuser", True)
        extra_fields.setdefault("is_active", True)
        # Les drapeaux techniques Django superuser n'impliquent jamais un rôle interne SikaID.
        extra_fields.setdefault("is_internal_staff", False)

        if extra_fields.get("is_staff") is not True:
            raise ValueError("Superuser must have is_staff=True.")
        if extra_fields.get("is_superuser") is not True:
            raise ValueError("Superuser must have is_superuser=True.")

        return self._create_user(email, password, **extra_fields)


class User(AbstractUser):
    """Modèle User SikaID personnalisé indexé par UUID avec email unique normalisé."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    username = None
    email = models.EmailField(unique=True)
    is_email_verified = models.BooleanField(default=False)
    # Projection synchronisée maintenue exclusivement par le cycle de vie InternalRoleAssignment.
    is_internal_staff = models.BooleanField(default=False)
    session_nonce = models.UUIDField(default=uuid.uuid4)
    password_changed_at = models.DateTimeField(null=True, blank=True)

    USERNAME_FIELD = "email"
    REQUIRED_FIELDS: list[str] = []

    objects = UserManager()

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=Q(email=Lower("email")),
                name="ck_user_email_lowercase",
            ),
        ]

    def clean(self) -> None:
        """Normalise l'email avant la validation du modèle."""
        super().clean()
        self.email = normalize_email_address(self.email)

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Persiste toujours les adresses email normalisées en minuscules."""
        self.email = normalize_email_address(self.email)
        super().save(*args, **kwargs)

    def _get_session_auth_hash(self, secret: str | None = None) -> str:
        """Calcule un HMAC-SHA256 liant le hash de mot de passe à session_nonce."""
        key_salt = "apps.users.models.User.get_session_auth_hash"
        value = f"{self.password}:{self.session_nonce}"
        return salted_hmac(
            key_salt,
            value,
            secret=secret,
            algorithm="sha256",
        ).hexdigest()

    def __str__(self) -> str:
        return self.email


class MFAMethod(models.TextChoices):
    """Méthodes de facteur MFA prises en charge."""

    TOTP = "totp", "TOTP"


class MFAStatus(models.TextChoices):
    """États du cycle de vie d'une configuration MFA utilisateur."""

    PENDING = "pending", "Pending"
    ENABLED = "enabled", "Enabled"
    DISABLED = "disabled", "Disabled"


class UserMFA(models.Model):
    """État MFA TOTP par utilisateur, secret chiffré et verrouillage brute-force PostgreSQL."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.OneToOneField(User, on_delete=models.CASCADE, related_name="mfa")
    method = models.CharField(
        max_length=16,
        choices=MFAMethod.choices,
        default=MFAMethod.TOTP,
    )
    status = models.CharField(
        max_length=16,
        choices=MFAStatus.choices,
        default=MFAStatus.PENDING,
    )
    secret_encrypted = models.TextField()
    confirmed_at = models.DateTimeField(null=True, blank=True)
    last_used_timestep = models.BigIntegerField(null=True, blank=True)
    failed_attempts = models.PositiveSmallIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"UserMFA(user_id={self.user_id}, status={self.status})"


class MFAChallengePurpose(models.TextChoices):
    """Finalités autorisées pour les challenges MFA de pré-authentification."""

    MFA_VERIFY = "mfa_verify", "MFA Verification"
    MFA_ENROLLMENT = "mfa_enrollment", "MFA Enrollment"


class ConsumedMFAChallenge(models.Model):
    """Registre PostgreSQL durable garantissant l'usage unique des challenges MFA."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    challenge_hash = models.CharField(max_length=64, unique=True)
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="consumed_mfa_challenges",
    )
    purpose = models.CharField(max_length=32, choices=MFAChallengePurpose.choices)
    consumed_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(null=False)

    class Meta:
        indexes = [
            models.Index(fields=("expires_at",), name="idx_consumed_mfa_expires_at"),
            models.Index(fields=("user", "consumed_at"), name="idx_consumed_mfa_user_cons"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(purpose__in=["mfa_verify", "mfa_enrollment"]),
                name="ck_consumed_mfa_challenge_purpose_valid",
            ),
            models.CheckConstraint(
                condition=Q(expires_at__gt=F("consumed_at")),
                name="ck_consumed_mfa_challenge_expires_after_consumed",
            ),
        ]

    def __str__(self) -> str:
        return f"ConsumedMFAChallenge(user_id={self.user_id}, purpose={self.purpose})"


class RecoveryCode(models.Model):
    """Code de secours MFA haché à usage unique appartenant à un utilisateur."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="recovery_codes",
    )
    code_hash = models.CharField(max_length=128)
    used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        indexes = [
            models.Index(fields=("user", "used_at"), name="idx_recovery_code_user_used"),
        ]

    def __str__(self) -> str:
        return f"RecoveryCode(user_id={self.user_id}, used={self.used_at is not None})"


class PasswordResetToken(models.Model):
    """Jeton haché à usage unique de réinitialisation de mot de passe."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="password_reset_tokens",
    )
    token_hash = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"PasswordResetToken(user_id={self.user_id})"


class EmailVerificationToken(models.Model):
    """Jeton haché à usage unique de vérification d'adresse email."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="email_verification_tokens",
    )
    token_hash = models.CharField(max_length=64, unique=True)
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
    revoked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"EmailVerificationToken(user_id={self.user_id})"
