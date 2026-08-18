from app.services.log_processor import LogProcessor


processor = LogProcessor()

events = processor.process_file("data/logs/auth.log")

print(f"Total events processed: {len(events)}")
print()

for number, event in enumerate(events, start=1):
    print(f"Event {number}")
    print(f"  Type: {event['event_type']}")
    print(f"  User: {event['username']}")
    print(f"  Source IP: {event['source_ip']}")
    print(f"  Status: {event['status']}")
    print(f"  Severity: {event['severity']}")
    print()