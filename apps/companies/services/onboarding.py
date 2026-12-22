"""Service atomique d'onboarding d'entreprise et coordinateur MFA post-commit (§7.1)."""

import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.db import transaction
from django.utils import timezone
from django.utils.text import slugify

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.exceptions import (
    EmailNotVerifiedError,
    OnboardingSessionInvalidError,
    SlugGenerationError,
)
from apps.companies.models import (
    Company,
    CompanyApplication,
    CompanyApplicationStatus,
    CompanyApplicationType,
    CompanyStatus,
    Membership,
    MembershipStatus,
)
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.users.models import MFAChallengePurpose, MFAStatus, User, UserMFA
from apps.users.services.preauth import (
    PreAuthChallenge,
    PreAuthStorageUnavailableError,
    create_preauth_challenge,
)
from apps.users.services.sessions import is_session_hash_valid

logger = logging.getLogger(__name__)

MAX_SLUG_BASE_LENGTH = 100
MAX_SLUG_GENERATION_ATTEMPTS = 8


@dataclass(frozen=True)
class OnboardingApplicationInput:
    """Champs d'entrée validés pour la soumission d'un dossier d'onboarding d'entreprise."""

    company_name: str
    legal_name: str
    registration_number: str
    country_code: str = "TG"
    tax_id: str = ""
    registered_address: str = ""
    business_sector: str = ""
    contact_email: str = ""
    contact_phone: str = ""


@dataclass(frozen=True)
class OnboardingPhaseAResult:
    """Artefacts PostgreSQL validés en Phase A et drapeaux MFA de défense en profondeur."""

    user: User
    company: Company
    application: CompanyApplication
    has_enabled_mfa: bool
    session_has_mfa: bool


@dataclass(frozen=True)
class OnboardingPostCommitOutcome:
    """Résultat post-commit Phase B déterminant la réponse HTTP et les cookies (§7.1)."""

    next_step: str
    mfa_challenge_started: bool
    must_logout_session: bool
    preauth_challenge: PreAuthChallenge | None = None


def generate_unique_company_slug(company_name: str) -> str:
    """Génère côté serveur un slug URL unique <= 120 caractères depuis le nom de l'entreprise."""
    base = slugify(company_name)[:MAX_SLUG_BASE_LENGTH].strip("-") or "company"
    if not Company.objects.filter(slug=base).exists():
        return base

    for _ in range(MAX_SLUG_GENERATION_ATTEMPTS):
        candidate = f"{base}-{secrets.token_hex(4)}"
        if not Company.objects.filter(slug=candidate).exists():
            return candidate

    raise SlugGenerationError()


def _is_strict_int(value: object) -> bool:
    """Retourne True uniquement pour des horodatages entiers purs (hors booléens)."""
    return isinstance(value, int) and not isinstance(value, bool)


def create_company_onboarding(
    *,
    user_id: uuid.UUID,
    session_hash: str | None,
    session_mfa_verified_at: object,
    payload: OnboardingApplicationInput,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> OnboardingPhaseAResult:
    """Exécute la Phase A de §7.1 dans une transaction PostgreSQL atomique unique.

    Ordre des verrous (exception onboarding §3.7) : verrouille d'abord User car Company
    n'existe pas encore, revalide user/email/session après verrou, crée Company, les 4 rôles
    système tenant, l'adhésion Owner, le dossier CompanyApplication d'onboarding, fait tourner
    session_nonce si ``not (has_enabled_mfa and session_has_mfa)``, puis enregistre
    AuditLog(company.onboarding_submitted).
    """
    current_time = now or timezone.now()
    session_has_mfa = _is_strict_int(session_mfa_verified_at)

    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(pk=user_id)
        if not locked_user.is_active or not is_session_hash_valid(locked_user, session_hash):
            raise OnboardingSessionInvalidError()
        if not locked_user.is_email_verified:
            raise EmailNotVerifiedError()

        slug = generate_unique_company_slug(payload.company_name)
        company = Company.objects.create(
            name=payload.company_name.strip(),
            slug=slug,
            country_code=payload.country_code.strip().upper(),
            status=CompanyStatus.PENDING_VALIDATION,
        )
        roles_by_code = create_tenant_system_roles(company)
        Membership.objects.create(
            user=locked_user,
            company=company,
            role=roles_by_code["owner"],
            status=MembershipStatus.ACTIVE,
        )
        application = CompanyApplication.objects.create(
            company=company,
            application_type=CompanyApplicationType.ONBOARDING,
            submitted_by=locked_user,
            legal_name=payload.legal_name.strip(),
            registration_number=payload.registration_number.strip(),
            tax_id=payload.tax_id.strip(),
            registered_address=payload.registered_address.strip(),
            business_sector=payload.business_sector.strip(),
            contact_email=payload.contact_email.strip().lower(),
            contact_phone=payload.contact_phone.strip(),
            status=CompanyApplicationStatus.SUBMITTED,
            submitted_at=current_time,
        )

        has_enabled_mfa = UserMFA.objects.filter(
            user=locked_user,
            status=MFAStatus.ENABLED,
        ).exists()
        if not (has_enabled_mfa and session_has_mfa):
            locked_user.session_nonce = uuid.uuid4()
            locked_user.save(update_fields=["session_nonce"])

        record_audit_event(
            action=AuditAction.COMPANY_ONBOARDING_SUBMITTED,
            actor_type=AuditActorType.USER,
            actor_user=locked_user,
            company=company,
            target_type="company_application",
            target=application,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "company_slug": company.slug,
                "application_type": CompanyApplicationType.ONBOARDING,
                "has_enabled_mfa": has_enabled_mfa,
                "session_has_mfa": session_has_mfa,
            },
            **request_meta,
        )

    return OnboardingPhaseAResult(
        user=locked_user,
        company=company,
        application=application,
        has_enabled_mfa=has_enabled_mfa,
        session_has_mfa=session_has_mfa,
    )


def resolve_onboarding_post_commit(
    phase_a: OnboardingPhaseAResult,
    *,
    redis_client: Any = None,
) -> OnboardingPostCommitOutcome:
    """Exécute la Phase B de §7.1 après COMMIT PostgreSQL (3 cas MFA + panne Redis)."""
    # Cas 1 : MFA déjà activé ET vérifié dans la session courante.
    if phase_a.has_enabled_mfa and phase_a.session_has_mfa:
        return OnboardingPostCommitOutcome(
            next_step="awaiting_validation",
            mfa_challenge_started=False,
            must_logout_session=False,
        )

    # Cas 2 (défense en profondeur) : MFA activé en base sans mfa_verified_at en session.
    if phase_a.has_enabled_mfa:
        purpose = MFAChallengePurpose.MFA_VERIFY
        nominal_next_step = "mfa_verification_required"
        fallback_next_step = "relogin_for_mfa_verification"
    # Cas 3 : MFA pas encore activé sur le compte utilisateur -> enrôlement obligatoire.
    else:
        purpose = MFAChallengePurpose.MFA_ENROLLMENT
        nominal_next_step = "mfa_enrollment_required"
        fallback_next_step = "relogin_for_mfa_enrollment"

    try:
        challenge = create_preauth_challenge(
            user=phase_a.user,
            purpose=purpose,
            redis_client=redis_client,
        )
    except PreAuthStorageUnavailableError:
        logger.warning(
            "Redis indisponible post-commit pendant l'onboarding pour company_id=%s ; "
            "repli vers %s.",
            phase_a.company.id,
            fallback_next_step,
        )
        return OnboardingPostCommitOutcome(
            next_step=fallback_next_step,
            mfa_challenge_started=False,
            must_logout_session=True,
        )

    return OnboardingPostCommitOutcome(
        next_step=nominal_next_step,
        mfa_challenge_started=True,
        must_logout_session=True,
        preauth_challenge=challenge,
    )
