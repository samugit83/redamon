import os

from flask import Flask, jsonify

from . import db
from .routes import auth, catalog, orders


def create_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = os.environ.get("SESSION_KEY") or os.urandom(32)
    app.config["DATABASE"] = os.environ.get("DATABASE", "/tmp/shop.db")
    db.init_app(app)
    app.register_blueprint(auth.bp, url_prefix="/api/auth")
    app.register_blueprint(catalog.bp, url_prefix="/api/products")
    app.register_blueprint(orders.bp, url_prefix="/api/orders")

    @app.get("/")
    def index():
        return jsonify(service="northwind-shop", api=["/api/auth/login", "/api/products", "/api/orders"])

    @app.get("/healthz")
    def healthz():
        return "ok"

    return app
