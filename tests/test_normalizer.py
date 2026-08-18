from app.services.log_normalizer import LogNormalizer


normalizer = LogNormalizer()


test_log = (
    "Aug 16 22:15:01 server sshd[1001]: "
    "Failed password for admin from 192.168.1.50 "
    "port 54321 ssh2"
)


result = normalizer.normalize(test_log)


print("Normalized Event:")
print(result)