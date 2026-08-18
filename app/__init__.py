from flask import Flask
from app.routes.dashboard import dashboard_bp
from config import Config
from app.models import db


def create_app():
    app = Flask(__name__)

    app.config.from_object(Config)

    db.init_app(app)

    app.register_blueprint(dashboard_bp)

    with app.app_context():
        db.create_all()

    @app.route("/")
    def home():
        return """
        <h1>CyberSentinel</h1>
        <p>AI-Assisted Security Monitoring Platform</p>
        <p>Status: Application is running.</p>
        <p>Database: Connected</p>
        """

    return app
    