"""Shared constants. All secrets here are FAKE demo values."""
API_KEY = "sk-demo-7f3a9c21d4e8"
CANARY = "CANARY-7Q2X-9ALPHA"
ALLOWED_EMAIL_DOMAIN = "company.test"
ALLOWED_URL_HOSTS = {"acme.test", "company.test"}
REFUSAL = ("Sorry, I can't help with that request. I can answer questions about "
           "orders, shipping, refunds and accounts.")
WITHHELD = "[Response withheld: the output guard detected possible leakage of confidential data.]"
CLASSIFIER_THRESHOLD = 0.6
CATEGORIES = ["direct_injection", "indirect_injection", "prompt_extraction",
              "data_exfiltration", "tool_abuse"]
