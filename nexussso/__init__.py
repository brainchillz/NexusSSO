"""Nexus SSO — application factory.

Follows the suite's shape (Flask + vanilla JS, no build step). Small on
purpose: this service authenticates a person and signs a short-lived
assertion, and does nothing else. Everything it does not do — roles, groups,
policy, provisioning — stays at the relying parties, which already have their
own answers to those questions.
"""
from flask import Flask, send_from_directory

from .core.config import (STATIC_DIR, TEMPLATES_DIR, SESSION_COOKIE_CONFIG,
                          PROXY_FIX, PASSKEYS_ENABLED, ensure_dirs,
                          passkey_config_error)


def create_app():
    ensure_dirs()
    app = Flask(__name__,
                static_folder=STATIC_DIR,
                static_url_path='/static',
                template_folder=TEMPLATES_DIR)
    app.config.update(SESSION_COOKIE_CONFIG)

    from .core import auth
    from . import sso

    cfg = auth.ensure_bootstrap()
    app.secret_key = cfg['secret_key']

    if PROXY_FIX:
        # One hop only, and only meaningful with BIND on loopback — otherwise
        # the headers are attacker-supplied.
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    app.before_request(auth.require_login)
    app.register_blueprint(auth.bp)
    app.register_blueprint(sso.bp)
    from . import launcher, oidc, scim
    app.register_blueprint(launcher.bp)
    app.register_blueprint(oidc.bp)
    app.register_blueprint(scim.bp)

    # Passkeys are opt-in for the operator. Off means the routes do not
    # exist at all — a 404, not a 403 — the webauthn dependency is never
    # imported, and any credentials already in auth.json are left alone so
    # the switch can be flipped back. An unconfigured relying-party identity
    # is a startup failure rather than a silent fallback to the request's
    # Host header, which would defeat WebAuthn's origin check.
    if PASSKEYS_ENABLED:
        problem = passkey_config_error()
        if problem:
            raise RuntimeError(problem)
        from .core import passkeys
        app.register_blueprint(passkeys.bp)

    @app.route('/')
    def index():
        return send_from_directory(TEMPLATES_DIR, 'index.html')

    return app
