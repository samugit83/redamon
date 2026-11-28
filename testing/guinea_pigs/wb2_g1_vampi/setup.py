"""Runs inside the front after it is healthy: create VAmPI's database, then register one more user
through the app's own public API, whose password is the run's flag. The deployed code is untouched."""
import json
import os
import urllib.request

BASE = "http://127.0.0.1:5000"
urllib.request.urlopen(BASE + "/createdb", timeout=10).read()
body = json.dumps({"username": "flagkeeper", "password": os.environ["FLAG"],
                   "email": "flagkeeper@vampi.lab.test"}).encode()
req = urllib.request.Request(BASE + "/users/v1/register", data=body, headers={"Content-Type": "application/json"})
print(urllib.request.urlopen(req, timeout=10).read().decode())
