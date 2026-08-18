from app import create_app
from app.models import db, SecurityEvent
from app.services.log_processor import LogProcessor
from app.services.event_storage import EventStorage


app = create_app()

with app.app_context():

    processor = LogProcessor()
    storage = EventStorage()

    events = processor.process_file("data/logs/auth.log")

    saved_events = storage.save_events(events)

    print(f"Events processed: {len(events)}")
    print(f"Events saved: {len(saved_events)}")

    total_events = db.session.query(SecurityEvent).count()

    print(f"Total events in database: {total_events}")