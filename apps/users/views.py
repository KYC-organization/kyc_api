"""Endpoints CSRF, connexion (§6), déconnexion (§3.2/§3.4.C) et MFA (§3.4–§3.6)."""

from typing import Any

from django.conf import settings
from django.contrib.auth import HASH_SESSION_KEY, logout, update_session_auth_hash
from django.middleware.csrf import get_token
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.users.authentication import (
    PreAuthCookieAuthentication,
    PreAuthRejectedAPIException,
    PreAuthServiceUnavailableAPIException,
)
from apps.users.exceptions import MFAError
from apps.users.serializers import (
    AuthMeResponseSerializer,
    CsrfTokenResponseSerializer,
    GenericDetailResponseSerializer,
    LoginRequestSerializer,
    LoginResponseSerializer,
    MFAConfirmRequestSerializer,
    MFAConfirmResponseSerializer,
    MFADisableRequestSerializer,
    MFAEnrollResponseSerializer,
    MFAVerifyRequestSerializer,
    MFAVerifyResponseSerializer,
    PasswordResetConfirmSerializer,
    PasswordResetRequestSerializer,
    RegisterRequestSerializer,
    VerifyEmailRequestSerializer,
)
from apps.users.services.account import (
    confirm_password_reset,
    register_user,
    request_password_reset,
    verify_email_token,
)
from apps.users.services.auth import LoginDecision, evaluate_login_credentials
from apps.users.services.me import build_auth_me_payload
from apps.users.services.mfa import (
    confirm_mfa,
    disable_mfa,
    enroll_mfa,
    logout_preauth_challenge,
    verify_mfa,
)
from apps.users.services.preauth import (
    PreAuthChallengeData,
    PreAuthStorageUnavailableError,
    attach_preauth_cookie,
    clear_preauth_cookie,
    create_preauth_challenge,
)
from apps.users.services.sessions import open_authenticated_session
from apps.users.throttles import (
    LoginEmailRateThrottle,
    LoginIPRateThrottle,
    PasswordResetEmailRateThrottle,
    PasswordResetIPRateThrottle,
    RegisterEmailRateThrottle,
    RegisterIPRateThrottle,
)


def _apply_no_store_headers(response: Response) -> Response:
    """Applique les en-têtes stricts no-store sur les réponses d'authentification sensibles."""
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    return response


def _apply_me_security_headers(response: Any) -> Any:
    """Applique no-store, no-cache et nosniff sur les réponses de session utilisateur."""
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    response["X-Content-Type-Options"] = "nosniff"
    return response


def _delete_session_cookie(response: Response) -> None:
    """Supprime le cookie de session Django avec les attributs configurés."""
    response.delete_cookie(
        settings.SESSION_COOKIE_NAME,
        path=settings.SESSION_COOKIE_PATH,
        domain=settings.SESSION_COOKIE_DOMAIN,
        samesite=settings.SESSION_COOKIE_SAMESITE,
    )


def _get_audit_request_meta(request: Request) -> dict[str, str | None]:
    """Extrait les métadonnées sûres de la requête pour les entrées AuditLog."""
    return {
        "ip_address": request.META.get("REMOTE_ADDR"),
        "user_agent": request.META.get("HTTP_USER_AGENT", ""),
        "request_id": request.META.get("HTTP_X_REQUEST_ID", ""),
    }


def _extract_mfa_auth_context(request: Request) -> tuple[PreAuthChallengeData | None, str | None]:
    """Retourne (preauth_challenge, None) en pré-auth ou (None, session_hash) en session."""
    if isinstance(request.auth, PreAuthChallengeData):
        return request.auth, None
    session_hash = request._request.session.get(HASH_SESSION_KEY)
    return None, session_hash if isinstance(session_hash, str) else None


def _record_login_failure_audit(request: Request, decision: LoginDecision) -> None:
    """Enregistre un AuditLog d'échec de connexion avec hash SHA-256 uniquement (jamais l'email)."""
    meta = _get_audit_request_meta(request)
    if decision.user is not None:
        record_audit_event(
            action=AuditAction.AUTH_LOGIN,
            actor_type=AuditActorType.USER,
            actor_user=decision.user,
            outcome=AuditOutcome.FAILURE,
            metadata={
                "email_sha256": decision.email_sha256,
                "reason": "invalid_credentials",
            },
            **meta,
        )
        return

    record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_type=AuditActorType.SYSTEM,
        outcome=AuditOutcome.FAILURE,
        metadata={
            "email_sha256": decision.email_sha256,
            "reason": "invalid_credentials",
        },
        **meta,
    )


def _handle_preauth_login_step(request: Request, decision: LoginDecision) -> Response:
    """Émet le challenge pré-auth Redis et le cookie HttpOnly pour vérification/enrôlement MFA."""
    assert decision.user is not None
    assert decision.preauth_purpose is not None
    try:
        challenge = create_preauth_challenge(
            user=decision.user,
            purpose=decision.preauth_purpose,
        )
    except PreAuthStorageUnavailableError:
        return _apply_no_store_headers(
            Response(
                {
                    "code": "SERVICE_UNAVAILABLE",
                    "detail": "Service d'authentification temporairement indisponible.",
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        )

    record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_type=AuditActorType.USER,
        actor_user=decision.user,
        outcome=AuditOutcome.SUCCESS,
        metadata={"next_step": decision.next_step},
        **_get_audit_request_meta(request),
    )
    response = Response({"next_step": decision.next_step}, status=status.HTTP_200_OK)
    attach_preauth_cookie(response, challenge)
    return _apply_no_store_headers(response)


class _MFAAuthAPIView(APIView):
    """APIView de base traduisant les exceptions métier MFA et pré-auth en JSON structuré."""

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit MFAError et erreurs pré-auth avec Cache-Control: no-store et purge cookie."""
        if isinstance(exc, MFAError):
            response = Response(exc.to_payload(), status=exc.status_code)
            if exc.clear_preauth_cookie:
                clear_preauth_cookie(response)
            return _apply_no_store_headers(response)

        if isinstance(exc, PreAuthRejectedAPIException):
            response = Response(
                {"code": exc.error_code, "detail": exc.error_detail},
                status=status.HTTP_401_UNAUTHORIZED,
            )
            clear_preauth_cookie(response)
            return _apply_no_store_headers(response)

        if isinstance(exc, PreAuthServiceUnavailableAPIException):
            response = Response(
                {"code": "SERVICE_UNAVAILABLE", "detail": str(exc.detail)},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
            return _apply_no_store_headers(response)

        return super().handle_exception(exc)


@method_decorator(ensure_csrf_cookie, name="dispatch")
class CsrfTokenView(APIView):
    """Émet le cookie csrftoken et retourne sa valeur en JSON pour les clients SPA (§3.8)."""

    authentication_classes: list[type] = []
    permission_classes = [AllowAny]

    @extend_schema(responses=CsrfTokenResponseSerializer)
    def get(self, request: Request) -> Response:
        """Retourne un jeton CSRF neuf ou existant et pose le cookie csrftoken host-only."""
        token = get_token(request)
        return _apply_no_store_headers(Response({"csrfToken": token}, status=status.HTTP_200_OK))


class AuthMeView(APIView):
    """GET /api/v1/auth/me — profil utilisateur sûr, état MFA et entreprises actives."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated]

    def finalize_response(
        self,
        request: Request,
        response: Response,
        *args: Any,
        **kwargs: Any,
    ) -> Response:
        """Applique no-store, no-cache et nosniff sur toutes les réponses /auth/me."""
        finalized = super().finalize_response(request, response, *args, **kwargs)
        return _apply_me_security_headers(finalized)

    @extend_schema(
        operation_id="v1_auth_me_retrieve",
        tags=["Auth"],
        summary="Consulter la session utilisateur et ses appartenances entreprises actives",
        responses={200: AuthMeResponseSerializer},
    )
    def get(self, request: Request) -> Response:
        """Retourne l'état session/MFA et les appartenances actives sans donnée staff."""
        payload = build_auth_me_payload(user=request.user, session=request._request.session)
        return Response(payload, status=status.HTTP_200_OK)


@method_decorator(csrf_protect, name="dispatch")
class LoginView(APIView):
    """Authentifie les identifiants et exécute les 4 branches de connexion du §6."""

    authentication_classes: list[type] = []
    permission_classes = [AllowAny]
    throttle_classes = [LoginIPRateThrottle, LoginEmailRateThrottle]

    @extend_schema(
        request=LoginRequestSerializer,
        responses=LoginResponseSerializer,
    )
    def post(self, request: Request) -> Response:
        """Vérifie email/mot de passe et ouvre une session ou démarre un challenge pré-auth MFA."""
        serializer = LoginRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        decision = evaluate_login_credentials(
            email=serializer.validated_data["email"],
            password=serializer.validated_data["password"],
        )
        if not decision.authenticated or decision.user is None:
            _record_login_failure_audit(request, decision)
            return _apply_no_store_headers(
                Response(
                    {
                        "code": "INVALID_CREDENTIALS",
                        "detail": "Identifiants invalides.",
                    },
                    status=status.HTTP_401_UNAUTHORIZED,
                )
            )

        if decision.preauth_purpose is not None:
            return _handle_preauth_login_step(request, decision)

        open_authenticated_session(request, decision.user, mfa_verified=False)
        record_audit_event(
            action=AuditAction.AUTH_LOGIN,
            actor_type=AuditActorType.USER,
            actor_user=decision.user,
            outcome=AuditOutcome.SUCCESS,
            metadata={"next_step": "authenticated"},
            **_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response({"next_step": "authenticated"}, status=status.HTTP_200_OK)
        )


def _flush_django_session_if_present(request: Request) -> None:
    """Vide toute session Django sous-jacente et journalise AUTH_LOGOUT si authentifié."""
    raw_request = request._request
    if raw_request.user and raw_request.user.is_authenticated:
        actor_user = raw_request.user
        logout(raw_request)
        record_audit_event(
            action=AuditAction.AUTH_LOGOUT,
            actor_type=AuditActorType.USER,
            actor_user=actor_user,
            outcome=AuditOutcome.SUCCESS,
            **_get_audit_request_meta(request),
        )
    elif raw_request.session.session_key:
        raw_request.session.flush()


@method_decorator(csrf_protect, name="dispatch")
class LogoutView(_MFAAuthAPIView):
    """Déconnexion idempotente protégée CSRF pour sessions Django et cookies pré-auth."""

    authentication_classes = [PreAuthCookieAuthentication, SessionAuthentication]
    permission_classes = [AllowAny]

    def handle_exception(self, exc: Exception) -> Response:
        """Garde la déconnexion idempotente (204) même si le cookie pré-auth a expiré."""
        if isinstance(exc, PreAuthRejectedAPIException):
            _flush_django_session_if_present(self.request)
            response = Response(status=status.HTTP_204_NO_CONTENT)
            _delete_session_cookie(response)
            clear_preauth_cookie(response)
            return _apply_no_store_headers(response)
        return super().handle_exception(exc)

    @extend_schema(request=None, responses={204: None})
    def post(self, request: Request) -> Response:
        """Consomme tout challenge pré-auth actif et vide la session Django de façon idempotente."""
        if isinstance(request.auth, PreAuthChallengeData):
            logout_preauth_challenge(
                challenge=request.auth,
                request_meta=_get_audit_request_meta(request),
            )

        _flush_django_session_if_present(request)
        response = Response(status=status.HTTP_204_NO_CONTENT)
        _delete_session_cookie(response)
        clear_preauth_cookie(response)
        return _apply_no_store_headers(response)


class MFAEnrollView(_MFAAuthAPIView):
    """Démarre l'enrôlement TOTP en pré-auth (mfa_enrollment) ou session volontaire (§3.4.C)."""

    authentication_classes = [PreAuthCookieAuthentication, SessionAuthentication]
    permission_classes = [IsAuthenticated]

    @extend_schema(request=None, responses=MFAEnrollResponseSerializer)
    def post(self, request: Request) -> Response:
        """Génère et stocke un secret TOTP chiffré en attente sans consommer le pré-auth."""
        challenge, session_hash = _extract_mfa_auth_context(request)
        result = enroll_mfa(
            user_id=request.user.id,
            challenge=challenge,
            session_hash=session_hash,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {
                    "secret": result.secret,
                    "provisioning_uri": result.provisioning_uri,
                    "issuer": result.issuer,
                },
                status=status.HTTP_200_OK,
            )
        )


class MFAConfirmView(_MFAAuthAPIView):
    """Confirme l'enrôlement TOTP en attente et émet 10 codes de récupération uniques (§3.4.C)."""

    authentication_classes = [PreAuthCookieAuthentication, SessionAuthentication]
    permission_classes = [IsAuthenticated]

    @extend_schema(
        request=MFAConfirmRequestSerializer,
        responses=MFAConfirmResponseSerializer,
    )
    def post(self, request: Request) -> Response:
        """Valide le 1er code TOTP, active la MFA et ouvre ou met à niveau la session."""
        serializer = MFAConfirmRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        challenge, session_hash = _extract_mfa_auth_context(request)
        result = confirm_mfa(
            user_id=request.user.id,
            totp_code=serializer.validated_data["code"],
            challenge=challenge,
            session_hash=session_hash,
            request_meta=_get_audit_request_meta(request),
        )

        response = Response(
            {
                "next_step": "authenticated",
                "recovery_codes": result.recovery_codes,
            },
            status=status.HTTP_200_OK,
        )
        if result.is_preauth:
            clear_preauth_cookie(response)
            open_authenticated_session(request, result.user, mfa_verified=True)
        else:
            raw_request = request._request
            raw_request.user = result.user
            update_session_auth_hash(raw_request, result.user)
            raw_request.session["mfa_verified_at"] = int(timezone.now().timestamp())
        return _apply_no_store_headers(response)


class MFAVerifyView(_MFAAuthAPIView):
    """Vérifie un code TOTP ou de récupération pour un challenge pré-auth mfa_verify (§3.4.C)."""

    authentication_classes = [PreAuthCookieAuthentication]
    permission_classes = [IsAuthenticated]

    @extend_schema(
        request=MFAVerifyRequestSerializer,
        responses=MFAVerifyResponseSerializer,
    )
    def post(self, request: Request) -> Response:
        """Valide TOTP/code de récupération, consomme le pré-auth et ouvre la session Django."""
        serializer = MFAVerifyRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        assert isinstance(request.auth, PreAuthChallengeData)

        result = verify_mfa(
            user_id=request.user.id,
            totp_code=serializer.validated_data.get("code"),
            recovery_code=serializer.validated_data.get("recovery_code"),
            challenge=request.auth,
            request_meta=_get_audit_request_meta(request),
        )

        response = Response({"next_step": "authenticated"}, status=status.HTTP_200_OK)
        clear_preauth_cookie(response)
        open_authenticated_session(request, result.user, mfa_verified=True)
        return _apply_no_store_headers(response)


class MFADisableView(_MFAAuthAPIView):
    """Désactive la MFA volontaire (interdit dès que la MFA obligatoire s'applique) (§3.6)."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated]

    @extend_schema(request=MFADisableRequestSerializer, responses={204: None})
    def post(self, request: Request) -> Response:
        """Vérifie mot de passe + facteur MFA, désactive la MFA, tourne le nonce et déconnecte."""
        serializer = MFADisableRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        _, session_hash = _extract_mfa_auth_context(request)

        disable_mfa(
            user_id=request.user.id,
            session_hash=session_hash,
            current_password=serializer.validated_data["current_password"],
            totp_code=serializer.validated_data.get("code"),
            recovery_code=serializer.validated_data.get("recovery_code"),
            request_meta=_get_audit_request_meta(request),
        )

        logout(request._request)
        response = Response(status=status.HTTP_204_NO_CONTENT)
        _delete_session_cookie(response)
        return _apply_no_store_headers(response)


class RegisterView(_MFAAuthAPIView):
    """Inscription utilisateur publique limitée en débit avec anti-énumération (§7.1)."""

    authentication_classes: list[type] = []
    permission_classes = [AllowAny]
    throttle_classes = [RegisterIPRateThrottle, RegisterEmailRateThrottle]

    @extend_schema(
        request=RegisterRequestSerializer,
        responses={202: GenericDetailResponseSerializer},
    )
    def post(self, request: Request) -> Response:
        """Crée un utilisateur non vérifié (si éligible) et envoie l'email via Celery."""
        serializer = RegisterRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        register_user(
            email=serializer.validated_data["email"],
            password=serializer.validated_data["password"],
            first_name=serializer.validated_data.get("first_name", ""),
            last_name=serializer.validated_data.get("last_name", ""),
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {
                    "detail": (
                        "Si cette adresse est éligible, un email de vérification a été envoyé."
                    )
                },
                status=status.HTTP_202_ACCEPTED,
            )
        )


class VerifyEmailView(_MFAAuthAPIView):
    """Endpoint public consommant un EmailVerificationToken (24 h, usage unique) (§7.1)."""

    authentication_classes: list[type] = []
    permission_classes = [AllowAny]

    @extend_schema(
        request=VerifyEmailRequestSerializer,
        responses={200: GenericDetailResponseSerializer},
    )
    def post(self, request: Request) -> Response:
        """Vérifie la propriété de l'adresse email via un jeton valide à usage unique."""
        serializer = VerifyEmailRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        verify_email_token(
            raw_token=serializer.validated_data["token"],
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {"detail": "Votre adresse email a été vérifiée."},
                status=status.HTTP_200_OK,
            )
        )


class PasswordResetRequestView(_MFAAuthAPIView):
    """Demande publique de réinitialisation de mot de passe avec anti-énumération (§3.6)."""

    authentication_classes: list[type] = []
    permission_classes = [AllowAny]
    throttle_classes = [PasswordResetIPRateThrottle, PasswordResetEmailRateThrottle]

    @extend_schema(
        request=PasswordResetRequestSerializer,
        responses={202: GenericDetailResponseSerializer},
    )
    def post(self, request: Request) -> Response:
        """Envoie un email de réinitialisation (30 min) si le compte existe et est actif."""
        serializer = PasswordResetRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        request_password_reset(
            email=serializer.validated_data["email"],
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {
                    "detail": (
                        "Si un compte correspond à cette adresse, un email de réinitialisation "
                        "a été envoyé."
                    )
                },
                status=status.HTTP_202_ACCEPTED,
            )
        )


class PasswordResetConfirmView(_MFAAuthAPIView):
    """Endpoint public consommant un PasswordResetToken et tournant session_nonce (§3.6)."""

    authentication_classes: list[type] = []
    permission_classes = [AllowAny]

    @extend_schema(
        request=PasswordResetConfirmSerializer,
        responses={200: GenericDetailResponseSerializer},
    )
    def post(self, request: Request) -> Response:
        """Définit le nouveau mot de passe et invalide immédiatement sessions et challenges."""
        serializer = PasswordResetConfirmSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        confirm_password_reset(
            raw_token=serializer.validated_data["token"],
            new_password=serializer.validated_data["new_password"],
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {"detail": "Votre mot de passe a été réinitialisé."},
                status=status.HTTP_200_OK,
            )
        )
