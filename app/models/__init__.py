from datetime import datetime

from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash


db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), default="analyst", nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class SecurityEvent(db.Model):
    __tablename__ = "security_events"

    id = db.Column(db.Integer, primary_key=True)

    timestamp = db.Column(db.DateTime, nullable=False)
    source = db.Column(db.String(100), nullable=False)
    event_type = db.Column(db.String(100), nullable=False)

    username = db.Column(db.String(100))
    source_ip = db.Column(db.String(100))
    destination = db.Column(db.String(255))

    status = db.Column(db.String(50))
    severity = db.Column(db.String(50))

    raw_message = db.Column(db.Text, nullable=False)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class DetectionRule(db.Model):
    __tablename__ = "detection_rules"

    id = db.Column(db.Integer, primary_key=True)

    name = db.Column(db.String(150), nullable=False)
    description = db.Column(db.Text)

    rule_type = db.Column(db.String(100), nullable=False)
    severity = db.Column(db.String(50), nullable=False)

    enabled = db.Column(db.Boolean, default=True)

    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)

    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)

    severity = db.Column(db.String(50), nullable=False)
    risk_score = db.Column(db.Integer, default=0)

    status = db.Column(db.String(50), default="open")

    source_ip = db.Column(db.String(100))
    username = db.Column(db.String(100))

    rule_id = db.Column(db.Integer, db.ForeignKey("detection_rules.id"))
    incident_id = db.Column(
    db.Integer,
    db.ForeignKey("incidents.id")
)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    rule = db.relationship("DetectionRule", backref="alerts")
    incident = db.relationship(
    "Incident",
    backref="alerts"
)

class Incident(db.Model):
    __tablename__ = "incidents"

    id = db.Column(db.Integer, primary_key=True)

    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text)

    severity = db.Column(db.String(50), nullable=False)
    risk_score = db.Column(db.Integer, default=0)

    status = db.Column(db.String(50), default="open")

    assigned_to = db.Column(db.Integer, db.ForeignKey("users.id"))

    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(
        db.DateTime,
        default=datetime.utcnow,
        onupdate=datetime.utcnow
    )

    analyst = db.relationship("User", backref="incidents")