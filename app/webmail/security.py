"""En-têtes HTTP de sécurité ajoutés à toutes les réponses."""

from flask import request

# CSP stricte : uniquement des ressources du même domaine, aucun script inline,
# interdiction d'être affiché dans une iframe (anti-clickjacking).
CONTENT_SECURITY_POLICY = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])

SECURITY_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def init_app(app):
    @app.after_request
    def set_security_headers(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        # Les pages contiennent des mails privés : pas de mise en cache (navigateur, proxy).
        if not response.headers.get("Cache-Control") and request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store"
        return response

