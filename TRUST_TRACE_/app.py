import os
from flask import Flask
from config import Config
from database.db_manager import init_db
from routes.scanner_routes import scanner_bp


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Ensure runtime directories exist
    os.makedirs(os.path.dirname(Config.SQLITE_DB_PATH), exist_ok=True)
    os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(Config.REPORT_FOLDER, exist_ok=True)
    os.makedirs(os.path.join(Config.BASE_DIR, "models"), exist_ok=True)
    os.makedirs(os.path.join(Config.BASE_DIR, "datasets"), exist_ok=True)

    # Initialize SQLite database
    init_db()

    # Register Blueprints
    app.register_blueprint(scanner_bp)

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(debug=True)
