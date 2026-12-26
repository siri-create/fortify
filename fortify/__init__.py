"""Fortify: a password security analyzer and attack simulator."""

from flask import Flask, jsonify
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException

from .config import Config
from .core.breach import BreachCheckError
from .routes import bp
from .security import InputError, init_security

ERROR_MESSAGES = {
    413: "That request is too large.",
    429: "Too many requests. Wait a minute and try again.",
    500: "Something went wrong on the server.",
}


def create_app(overrides: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.update(overrides or {})

    init_security(app)
    app.register_blueprint(bp)
    _register_error_handlers(app)
    return app


def _register_error_handlers(app: Flask) -> None:
    @app.errorhandler(InputError)
    def bad_input(error):
        return jsonify(error=str(error)), 400

    @app.errorhandler(CSRFError)
    def bad_csrf(_error):
        return jsonify(error="Your session has expired. Reload the page."), 400

    @app.errorhandler(BreachCheckError)
    def breach_unavailable(_error):
        return jsonify(error="The breach service could not be reached, so the result is "
                             "unknown. This does not mean the password is safe."), 502

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify(error=ERROR_MESSAGES.get(error.code, error.name)), error.code
