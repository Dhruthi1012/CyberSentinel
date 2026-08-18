from app.services.log_normalizer import LogNormalizer


class LogProcessor:
    """
    Reads raw log files and converts each log entry
    into a normalized security event.
    """

    def __init__(self):
        self.normalizer = LogNormalizer()

    def process_file(self, file_path):
        normalized_events = []

        with open(file_path, "r", encoding="utf-8") as log_file:
            for line in log_file:
                line = line.strip()

                if not line:
                    continue

                event = self.normalizer.normalize(line)
                normalized_events.append(event)

        return normalized_events