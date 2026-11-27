import os

# Supervisor token, injected by HA only when running as an add-on. Used for the
# Supervisor API (managing the Mosquitto add-on, see mosquitto.py). It must NOT
# fall back to HA_TOKEN: standalone there is no Supervisor, and a standalone HA
# token here would make mosquitto.py try to reach http://supervisor.
SUPERVISOR_TOKEN = os.environ.get("SUPERVISOR_TOKEN", "")

# Home Assistant REST API. As an add-on the Supervisor token reaches HA at
# http://supervisor/core/api. A standalone container sets HA_BASE_URL to HA's
# REST API (for example http://127.0.0.1:8123/api) and HA_TOKEN to a long-lived
# access token. HA is optional standalone: a blank token just turns off HA
# notifications and the area/notify-service dropdowns.
HA_TOKEN = os.environ.get("HA_TOKEN", "") or SUPERVISOR_TOKEN
_DEFAULT_HA_API = (
    "http://supervisor/core/api" if SUPERVISOR_TOKEN and not os.environ.get("HA_TOKEN")
    else "http://127.0.0.1:8123/api"
)
HA_API_URL = os.environ.get("HA_BASE_URL", _DEFAULT_HA_API)

def _headers() -> dict:
    return {"Authorization": f"Bearer {HA_TOKEN}", "Content-Type": "application/json"}

def _token() -> str:
    return HA_TOKEN
